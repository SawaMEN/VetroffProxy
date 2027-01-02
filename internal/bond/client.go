package bond

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/cluster"
	"github.com/SawaMEN/VetroffProxy/internal/i18n"
	"github.com/SawaMEN/VetroffProxy/internal/multihop"
	"golang.org/x/net/http2"
)

type pathState struct {
	pending                        int
	uploadPending, downloadPending int
	latency                        time.Duration
	retryAt                        time.Time
	inflightBytes                  int64
	uploadInflight                 int64
	downloadInflight               int64
	uploadBps, downloadBps         float64
	uploadSamples, downloadSamples uint64
	lastUpload, lastDownload       time.Time
}

func (p pathState) dirPending(op byte) int {
	if op == opWrite && (p.uploadPending > 0 || p.downloadPending > 0) {
		return p.uploadPending
	}
	if op == opRead && (p.uploadPending > 0 || p.downloadPending > 0) {
		return p.downloadPending
	}
	return p.pending
}

func (p pathState) dirInflight(op byte) int64 {
	if op == opWrite && (p.uploadInflight > 0 || p.downloadInflight > 0) {
		return p.uploadInflight
	}
	if op == opRead && (p.uploadInflight > 0 || p.downloadInflight > 0) {
		return p.downloadInflight
	}
	return p.inflightBytes
}

type Client struct {
	// VAT enables recovery across H3 and H2 on the same trusted hub.
	VAT                bool
	vatPaths           []vatPath
	Endpoints          []*url.URL
	Transport          http.RoundTripper
	RetryableH3        func(error) bool
	OnVATUploadACK     func(httpMajor int)
	OnVATRecovered     func()
	Username, Password string
	AttemptTimeout     time.Duration
	SetupTimeout       time.Duration
	// Pipeline is 0 (automatic), 4, or 8. Configure before Open.
	Pipeline int
	// PersistentLanes opts into negotiated records-v1 channels and coalescing.
	// RPC remains the default; lanes are an explicit per-session optimization.
	PersistentLanes bool
	// Adaptive enables throughput-aware data block scheduling.
	// Default false retains the prior Bonding scheduler and wire protocol.
	Adaptive bool
	// AutoTune controls the bounded 4/8-slot pipeline from measured data.
	// Requires Adaptive; disabled by default.
	AutoTune bool
	// TrafficMode is builtin (default), auto, latency or throughput.
	// A non-builtin mode requires Adaptive and affects data operations only.
	TrafficMode string
	// Weights are relative configured capacities (1..100), not traffic quotas.
	// ExpectedHub optionally pins the exit before the first destination dial.
	Weights     []int
	ExpectedHub string
	// RouteMode is empty (builtin bond) or smart (direct hub vs one trusted relay).
	RouteMode string
	// DirectOrigin is the verified coordinator origin in smart mode.
	DirectOrigin string
	mu           sync.Mutex
	authUser     string
	authPass     string
	authHeader   string
	qualityEpoch uint64
	widePipeline bool
	paths        []pathState
	routeMetrics []multihop.Measurement
	routeState   multihop.State
	next         uint64
	adaptiveNext [2]uint64 // Independent upload/download exploration clocks.
}

func (c *Client) proxyAuthHeader() string {
	c.mu.Lock()
	if c.authHeader != "" && c.authUser == c.Username && c.authPass == c.Password {
		h := c.authHeader
		c.mu.Unlock()
		return h
	}
	h := "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password))
	c.authUser, c.authPass, c.authHeader = c.Username, c.Password, h
	c.mu.Unlock()
	return h
}

func (c *Client) reserveForClass(tried []bool, op byte, payloadBytes int, priority trafficClass) (int, func(time.Duration, bool, int)) {
	c.mu.Lock()
	if len(c.paths) != len(c.Endpoints) {
		c.paths = make([]pathState, len(c.Endpoints))
		c.routeMetrics = make([]multihop.Measurement, len(c.Endpoints))
		c.routeState = multihop.State{}
		// Independent clients must not all probe the first configured node first.
		var seed [8]byte
		if _, err := rand.Read(seed[:]); err == nil {
			c.next = binary.BigEndian.Uint64(seed[:])
		}
		c.adaptiveNext = [2]uint64{c.next, c.next}
	}
	now := time.Now()
	qualityEpoch := c.qualityEpoch
	selected := -1
	best := time.Duration(1<<63 - 1)
	start := int(c.next % uint64(len(tried)))
	c.next++
	if c.Adaptive && (op == opWrite || op == opRead) {
		if priority == trafficLatency && c.TrafficMode != "" && c.TrafficMode != "builtin" {
			selected = c.pickLatency(tried, now)
		} else {
			selected = c.pickAdaptive(tried, op, payloadBytes, now)
		}
	} else if c.RouteMode == "smart" {
		var candStorage [8]multihop.Candidate
		var candidates []multihop.Candidate
		if len(tried) <= len(candStorage) {
			candidates = candStorage[:len(tried)]
		} else {
			candidates = make([]multihop.Candidate, len(tried))
		}
		for i := range tried {
			origin := bondOrigin(c.Endpoints[i])
			candidates[i] = multihop.Candidate{
				ID: origin, Direct: origin == c.DirectOrigin,
				Tried: tried[i], Active: c.paths[i].pending,
				RetryAt: c.paths[i].retryAt, Quality: c.routeMetrics[i],
			}
		}
		selected, c.routeState = multihop.Select(candidates, c.routeState, now)
	} else {
		for i := range tried {
			index := (start + i) % len(tried)
			if tried[index] {
				continue
			}
			p := c.paths[index]
			delay := p.latency
			if delay == 0 {
				delay = 100 * time.Millisecond
			}
			score := delay * time.Duration(p.pending+1)
			if len(c.Weights) == len(c.Endpoints) && c.Weights[index] > 0 {
				score /= time.Duration(c.Weights[index])
			}
			if p.latency == 0 && p.pending == 0 {
				score = 0
			}
			if now.Before(p.retryAt) {
				score += time.Hour
			}
			if selected < 0 || score < best {
				selected = index
				best = score
			}
		}
	}
	c.paths[selected].pending++
	if op == opWrite {
		c.paths[selected].uploadPending++
	} else if op == opRead {
		c.paths[selected].downloadPending++
	}
	reservedBytes := 0
	if c.Adaptive && (op == opWrite || op == opRead) {
		reservedBytes = payloadBytes
		if op == opRead {
			reservedBytes = chunkSize // reserve expected response size
		}
		c.paths[selected].inflightBytes += int64(reservedBytes)
		if op == opWrite {
			c.paths[selected].uploadInflight += int64(reservedBytes)
		} else {
			c.paths[selected].downloadInflight += int64(reservedBytes)
		}
	}
	c.mu.Unlock()
	var once sync.Once
	return selected, func(elapsed time.Duration, failed bool, deliveredBytes int) {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			p := &c.paths[selected]
			p.pending--
			if op == opWrite {
				p.uploadPending--
			} else if op == opRead {
				p.downloadPending--
			}
			if reservedBytes > 0 {
				p.inflightBytes -= int64(reservedBytes)
				if op == opWrite {
					p.uploadInflight -= int64(reservedBytes)
				} else {
					p.downloadInflight -= int64(reservedBytes)
				}
			}
			// Old-network replies must not reintroduce stale route quality or
			// cooldowns after NotifyNetworkChange reset the estimator.
			if qualityEpoch != c.qualityEpoch {
				return
			}
			if !failed {
				c.recordAdaptiveSample(selected, op, deliveredBytes, elapsed, time.Now())
			}
			if c.RouteMode == "smart" && !(c.Adaptive && op == opRead) {
				c.routeMetrics[selected] = multihop.Update(c.routeMetrics[selected], elapsed, failed, time.Now())
			}
			if failed {
				p.retryAt = time.Now().Add(5 * time.Second)
				return
			}
			p.retryAt = time.Time{}
			// Download goodput can include a long server/application wait.
			// Never confuse such waits with short control/write RTT estimates.
			if elapsed <= 0 || (c.Adaptive && op == opRead) {
				return
			}
			if p.latency == 0 {
				p.latency = elapsed
			} else {
				p.latency = (7*p.latency + elapsed) / 8
			}
		})
	}
}

func bondOrigin(u *url.URL) string { return cluster.OriginKey(u) }

// ResetRouteQuality invalidates all measured route durations after a confirmed
// OS network transition without disrupting established hub sessions.
func (c *Client) ResetRouteQuality() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.routeMetrics = make([]multihop.Measurement, len(c.Endpoints))
	c.routeState = multihop.State{}
	c.qualityEpoch++
	c.widePipeline = false
	c.vatPaths = nil
	c.adaptiveNext = [2]uint64{}
	for i := range c.paths {
		p := &c.paths[i]
		p.latency = 0
		p.retryAt = time.Time{}
		p.uploadBps, p.downloadBps = 0, 0
		p.uploadSamples, p.downloadSamples = 0, 0
		p.lastUpload, p.lastDownload = time.Time{}, time.Time{}
	}
}

func terminal(err error) bool {
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var roots x509.SystemRootsError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var operation *net.OpError
	return errors.As(err, &roots) || errors.As(err, &record) || errors.As(err, &alert) || (errors.As(err, &operation) && operation.Op == "remote error") || errors.As(err, &cert) || errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid)
}
func (c *Client) request(ctx context.Context, token []byte, hub string, op byte, seq, ack uint64, payload []byte) (block, error) {
	return c.requestInto(ctx, token, hub, op, seq, ack, payload, nil)
}
func (c *Client) requestInto(ctx context.Context, token []byte, hub string, op byte, seq, ack uint64, payload, responseBuffer []byte) (block, error) {
	return c.requestVia(ctx, c.Transport, token, hub, op, seq, ack, payload, responseBuffer)
}

func (c *Client) requestVia(ctx context.Context, transport http.RoundTripper, token []byte, hub string, op byte, seq, ack uint64, payload, responseBuffer []byte) (block, error) {
	return c.requestViaClass(ctx, transport, token, hub, op, seq, ack, payload, responseBuffer, trafficUnspecified)
}

func (c *Client) requestViaClass(ctx context.Context, transport http.RoundTripper, token []byte, hub string, op byte, seq, ack uint64, payload, responseBuffer []byte, priority trafficClass) (block, error) {
	var header [headerSize]byte
	header[0] = op
	copy(header[1:33], token)
	binary.BigEndian.PutUint64(header[33:41], seq)
	binary.BigEndian.PutUint64(header[41:49], ack)
	var triedStorage [8]bool
	var tried []bool
	if len(c.Endpoints) <= len(triedStorage) {
		tried = triedStorage[:len(c.Endpoints)]
	} else {
		tried = make([]bool, len(c.Endpoints))
	}
	authHeader := c.proxyAuthHeader()
	var last error
	// Hub records are idempotent within a bound session. A transient failure on
	// every entry must not immediately discard the destination socket. Allow
	// three bounded sweeps, retaining the exact token/sequence/payload for each.
	for attemptNumber := range 3 * len(tried) {
		if attemptNumber > 0 && attemptNumber%len(tried) == 0 {
			timer := time.NewTimer(time.Duration(attemptNumber/len(tried)) * 25 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return block{}, ctx.Err()
			}
			clear(tried)
		}
		if ctx.Err() != nil {
			return block{}, ctx.Err()
		}
		index, release := c.reserveForClass(tried, op, len(payload), priority)
		tried[index] = true
		timeout := c.attemptBudget(index, op)
		attempt, cancel := context.WithTimeout(ctx, timeout)
		endpoint := *c.Endpoints[index]
		endpoint.Path = Path
		frames := &frameSet{headerBuf: header, payload: payload}
		frames.header = frames.headerBuf[:]
		body, _ := frames.body()
		var route *vatAttempt
		if c.VAT {
			route = c.beginVAT(index, time.Now())
			attempt = context.WithValue(attempt, vatKey{}, route)
		}
		req, err := http.NewRequestWithContext(attempt, http.MethodPost, endpoint.String(), body)
		if err != nil {
			cancel()
			if route != nil {
				c.finishVAT(route, false, false, time.Now())
			}
			frames.close()
			release(0, true, 0)
			return block{}, err
		}
		req.ContentLength = int64(headerSize + len(payload))
		req.GetBody = frames.body
		req.Header.Set("Proxy-Authorization", authHeader)
		req.Header.Set("Content-Type", "application/octet-stream")
		if hub != "" {
			req.Header.Set("X-Vetroff-Bond-Hub", hub)
		}
		req.Header.Set("X-Vetroff-Bond-Wait", min(timeout/3, time.Second).String())
		started := time.Now()
		var resp *http.Response
		var directData []byte
		var direct bool
		if lanes, ok := transport.(*laneTransport); ok {
			resp, directData, direct, err = lanes.roundTripData(req, responseBuffer)
		} else {
			resp, err = transport.RoundTrip(req)
		}
		var data []byte
		status := 0
		if err == nil {
			status = resp.StatusCode
			if resp.ProtoMajor != 2 && resp.ProtoMajor != 3 {
				err = errors.New(i18n.Text("bond requires HTTP/2 or HTTP/3"))
			} else if direct {
				data = directData
				if len(data) > chunkSize {
					err = errors.New(i18n.Text("oversized bond response"))
				}
			} else {
				data, err = readBoundedInto(resp.Body, resp.ContentLength, chunkSize, responseBuffer)
				if len(data) > chunkSize {
					err = errors.New(i18n.Text("oversized bond response"))
				}
			}
			resp.Body.Close()
		}
		// EOF belongs only to a download record. Control/upload ACKs never
		// carry payload: accepting a different success shape can silently
		// discard bytes or acknowledge an upload that was never delivered.
		if err == nil && ((status == http.StatusCreated && (op != opRead || len(data) != 0)) ||
			(status == http.StatusOK && (op == opWrite || op == opFin || op == opClose) && len(data) != 0)) {
			err = errors.New("invalid bond success record")
		}
		if err == nil && op == opRead && status == 200 && len(data) == 0 {
			err = io.ErrUnexpectedEOF
		}
		elapsed := time.Since(started)
		cancel()
		frames.close() // Join any in-progress Read before an upload slot can be reused.
		retry := false
		if err != nil {
			var network net.Error
			h3Retry := c.RetryableH3 != nil && c.RetryableH3(err)
			var stream http2.StreamError
			streamRetry := errors.As(err, &stream) && (stream.Code == http2.ErrCodeInternal || stream.Code == http2.ErrCodeCancel || stream.Code == http2.ErrCodeRefusedStream)
			retry = !terminal(err) && (h3Retry || streamRetry || errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded))
		} else {
			retry = status == 429 || status == 408 || status == 503 || status == 504
		}
		measured := elapsed
		if op == opRead && (status != http.StatusOK || (c.RouteMode == "smart" && (!c.Adaptive || len(data) < adaptiveMinBytes))) {
			measured = 0
		} // Smart routing measures control/write ACKs, not long-poll idle delay.
		// A failed authorization/protocol response is not a successful route
		// measurement even when its HTTP round-trip itself succeeded.
		badStatus := status != 200 && status != 201 && status != 204
		if route != nil {
			// HTTP errors carry no information about transport reachability.
			// In particular, never replay a truncated authentication failure.
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
				retry = !terminal(err)
			}
			if route.rejected || (err != nil && status != 0 && badStatus) {
				retry = false
			}
			if c.finishVAT(route, ctx.Err() == nil && err != nil && retry, err == nil && !badStatus, time.Now()) && c.OnVATRecovered != nil {
				c.OnVATRecovered()
			}
		}
		invalidReply := err == nil && badStatus
		if invalidReply {
			measured = 0
		}
		accepted := err == nil && !retry && !invalidReply
		delivered := 0
		if accepted && op == opWrite && status == http.StatusOK && route != nil && c.OnVATUploadACK != nil {
			c.OnVATUploadACK(resp.ProtoMajor)
		}
		if accepted && attemptNumber == 0 && op == opWrite && status == http.StatusOK {
			delivered = len(payload)
		}
		if accepted && attemptNumber == 0 && op == opRead && status == http.StatusOK {
			delivered = len(data)
		}
		release(measured, !accepted, delivered)
		if err == nil && !retry {
			switch status {
			case 200:
				return block{data: data, lanes: resp.Header.Get(LaneHeader) == LaneVersion}, nil
			case 201:
				return block{eof: true}, nil
			case 204:
				return block{}, errPoll
			default:
				return block{}, fmt.Errorf(i18n.Text("bond HTTP status %d"), status)
			}
		}
		if !retry {
			return block{}, err
		}
		last = err
		if last == nil {
			last = fmt.Errorf(i18n.Text("bond HTTP status %d"), status)
		}
	}
	return block{}, last
}

var errPoll = errors.New("poll again")

type result struct {
	block
	err    error
	buffer []byte
}
type Stream struct {
	client                      *Client
	transport                   http.RoundTripper
	lanes                       *laneTransport
	small                       []byte
	flushTimer                  *time.Timer
	token                       [32]byte
	hub                         string
	ctx                         context.Context
	cancel                      context.CancelFunc
	once                        sync.Once
	writeMu, readMu             sync.Mutex
	nextUp, nextRead, nextFetch uint64
	writeClosed                 bool
	uploadSlots                 chan *[chunkSize]byte
	uploadPending               sync.WaitGroup
	readEOF                     bool
	readCtx                     context.Context
	readCancel                  context.CancelFunc
	current                     []byte
	futures                     map[uint64]chan result
	receivePool                 [][]byte
	currentBuffer               []byte
	uploadCapacity              int
	uploadBytes, downloadBytes  atomic.Uint64
	workers                     sync.WaitGroup
	ackMu                       sync.Mutex
	ack                         uint64
}

func (c *Client) Open(ctx context.Context, target string) (*Stream, error) {
	return c.OpenMode(ctx, target, Plain)
}

// OpenMode requires explicit confirmation from the common exit. Relays
// forward the opaque request and never interpret or replay datagrams.
func (c *Client) OpenMode(ctx context.Context, target string, mode Mode) (*Stream, error) {
	if !mode.valid(target) {
		return nil, errors.New("invalid bond mode or target")
	}
	switch c.TrafficMode {
	case "", "builtin":
	case "auto", "latency", "throughput":
		if !c.Adaptive {
			return nil, errors.New("bond traffic mode requires adaptive scheduling")
		}
	default:
		return nil, errors.New("unknown bond traffic mode")
	}
	if c.AutoTune && !c.Adaptive {
		return nil, errors.New("bond auto-tuning requires adaptive scheduling")
	}
	if c.RouteMode != "" && c.RouteMode != "smart" {
		return nil, errors.New("unknown bond route mode")
	}
	if c.RouteMode == "smart" {
		if c.ExpectedHub == "" || c.DirectOrigin == "" || len(c.Endpoints) < 2 {
			return nil, errors.New("smart bond route requires discovered hub and relay")
		}
		direct, relay := false, false
		for _, endpoint := range c.Endpoints {
			if endpoint == nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil {
				return nil, errors.New("smart bond routes require trusted HTTPS endpoints")
			}
			if bondOrigin(endpoint) == c.DirectOrigin {
				direct = true
			} else {
				relay = true
			}
		}
		if !direct || !relay {
			return nil, errors.New("smart bond route requires direct hub and relay")
		}
	}
	if c.Pipeline != 0 && c.Pipeline != 4 && c.Pipeline != window {
		return nil, errors.New(i18n.Text("bond pipeline must be auto, 4 or 8"))
	}
	if c.VAT && c.PersistentLanes {
		return nil, errors.New("VAT requires individual Bond records")
	}
	if len(c.Endpoints) < 1 || len(c.Endpoints) > 8 || (len(c.Endpoints) == 1 && c.ExpectedHub == "" && !c.VAT) || c.Transport == nil {
		return nil, errors.New(i18n.Text("bond requires two to eight trusted nodes"))
	}
	if c.ExpectedHub != "" {
		id, err := hex.DecodeString(c.ExpectedHub)
		if err != nil || len(id) != 32 || hex.EncodeToString(id) != c.ExpectedHub {
			return nil, errors.New(i18n.Text("invalid bond hub identity"))
		}
	}
	if len(c.Weights) != 0 {
		if len(c.Weights) != len(c.Endpoints) {
			return nil, errors.New(i18n.Text("invalid cluster configuration"))
		}
		for _, weight := range c.Weights {
			if weight < 1 || weight > 100 {
				return nil, errors.New(i18n.Text("invalid cluster configuration"))
			}
		}
	}
	streamCtx, cancel := context.WithCancel(ctx)
	s := &Stream{client: c, transport: c.Transport, ctx: streamCtx, cancel: cancel, futures: make(map[uint64]chan result), uploadSlots: make(chan *[chunkSize]byte, window)}
	s.uploadCapacity = c.pipelineDepth()
	for range s.uploadCapacity {
		s.uploadSlots <- nil
	}
	s.readCtx, s.readCancel = context.WithCancel(streamCtx)
	binary.BigEndian.PutUint64(s.token[:8], uint64(time.Now().Unix()))
	if _, err := rand.Read(s.token[8:]); err != nil {
		cancel()
		return nil, err
	}
	setupTimeout := c.SetupTimeout
	if setupTimeout <= 0 {
		setupTimeout = 15 * time.Second
	}
	setup, stop := context.WithTimeout(streamCtx, setupTimeout)
	defer stop()
	op, payload := opOpen, []byte(target)
	if mode != Plain {
		op, payload = opOpenExtended, append([]byte{byte(mode)}, payload...)
	}
	opened, err := c.request(setup, s.token[:], c.ExpectedHub, op, 0, 0, payload)
	if err != nil {
		cancel()
		return nil, err
	}
	if mode != Plain {
		if len(opened.data) != 33 || opened.data[32] != byte(mode) {
			cancel()
			return nil, errors.New("unconfirmed bond mode")
		}
		opened.data = opened.data[:32]
	}
	if len(opened.data) != 32 {
		cancel()
		return nil, errors.New(i18n.Text("invalid bond hub identity"))
	}
	s.hub = hex.EncodeToString(opened.data)
	if c.ExpectedHub != "" && s.hub != c.ExpectedHub {
		cancel()
		return nil, errors.New(i18n.Text("invalid bond hub identity"))
	}
	if opened.lanes && c.PersistentLanes {
		s.lanes = &laneTransport{base: c.Transport, ctx: streamCtx}
		s.transport = s.lanes
	}
	return s, nil
}
func (s *Stream) fetch() {
	seq := s.nextFetch
	s.nextFetch++
	out := make(chan result, 1)
	s.futures[seq] = out
	var responseBuffer []byte
	if n := len(s.receivePool); n > 0 {
		responseBuffer = s.receivePool[n-1]
		s.receivePool = s.receivePool[:n-1]
	} else {
		responseBuffer = make([]byte, chunkSize+1)
	}
	s.workers.Go(func() {
		for {
			s.ackMu.Lock()
			ack := s.ack
			s.ackMu.Unlock()
			priority := classifyTraffic(s.client.TrafficMode, opRead, 0, s.uploadBytes.Load(), s.downloadBytes.Load())
			b, err := s.client.requestViaClass(s.readCtx, s.transport, s.token[:], s.hub, opRead, seq, ack, nil, responseBuffer, priority)
			if errors.Is(err, errPoll) {
				continue
			}
			out <- result{block: b, err: err, buffer: responseBuffer}
			return
		}
	})
}
func (s *Stream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if s.readEOF {
		return 0, io.EOF
	}
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if len(s.current) == 0 {
		for s.nextFetch < s.nextRead+uint64(s.client.pipelineDepth()) {
			s.fetch()
		}
		select {
		case r := <-s.futures[s.nextRead]:
			if r.err != nil {
				s.receivePool = append(s.receivePool, r.buffer)
				s.cancel()
				return 0, r.err
			}
			if r.eof {
				s.receivePool = append(s.receivePool, r.buffer)
				s.readEOF = true
				s.readCancel()
				return 0, io.EOF
			}
			s.current = r.data
			s.currentBuffer = r.buffer
		case <-s.ctx.Done():
			return 0, s.ctx.Err()
		}
	}
	n := copy(p, s.current)
	s.downloadBytes.Add(uint64(n))
	s.current = s.current[n:]
	if len(s.current) == 0 {
		s.receivePool = append(s.receivePool, s.currentBuffer)
		s.currentBuffer = nil
		delete(s.futures, s.nextRead)
		s.nextRead++
		s.ackMu.Lock()
		s.ack = s.nextRead
		s.ackMu.Unlock()
	}
	return n, nil
}

// Write buffers at most eight upload blocks and one small-write accumulator.
// Workers can use independent nodes
// concurrently even when SOCKS/TCP supplies one small read at a time.
func (s *Stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeClosed {
		return 0, io.ErrClosedPipe
	}
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if s.lanes != nil && (len(s.small) > 0 || len(p) < chunkSize) {
		return s.coalesce(p)
	}
	return s.writeBlocks(p)
}

// acquireUpload runs under writeMu. On a smaller measured target, retire
// only free or returned slots. Workers retain their immutable retry payloads.
// Context cancellation always unblocks the writer, including while shrinking.
func (s *Stream) acquireUpload(desired int) (*[chunkSize]byte, error) {
	for s.uploadCapacity < desired {
		s.uploadSlots <- nil
		s.uploadCapacity++
	}
	for {
		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case buffer := <-s.uploadSlots:
			if s.uploadCapacity <= desired {
				return buffer, nil
			}
			s.uploadCapacity--
		}
	}
}

// writeBlocks runs under writeMu. Each slot owns one immutable retry payload.
func (s *Stream) writeBlocks(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		desired := s.client.pipelineDepth()
		if !s.client.AutoTune {
			desired = max(s.uploadCapacity, desired)
		}
		buffer, err := s.acquireUpload(desired)
		if err != nil {
			return written, err
		}
		n := min(len(p), chunkSize)
		if buffer == nil {
			buffer = new([chunkSize]byte)
		}
		payload := buffer[:n]
		copy(payload, p[:n])
		p = p[n:]
		seq := s.nextUp
		s.nextUp++
		written += n
		total := s.uploadBytes.Add(uint64(n))
		priority := classifyTraffic(s.client.TrafficMode, opWrite, n, total, s.downloadBytes.Load())
		s.uploadPending.Add(1)
		s.workers.Go(func() {
			defer s.uploadPending.Done()
			defer func() { s.uploadSlots <- buffer }()
			for {
				_, err := s.client.requestViaClass(s.ctx, s.transport, s.token[:], s.hub, opWrite, seq, 0, payload, nil, priority)
				if errors.Is(err, errPoll) {
					continue
				}
				if err != nil {
					s.cancel()
				}
				return
			}
		})
	}
	return written, nil
}
func (s *Stream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.writeClosed {
		return nil
	}
	s.writeClosed = true
	if err := s.flushSmall(); err != nil {
		return err
	}
	s.uploadPending.Wait()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	for {
		_, err := s.client.requestVia(s.ctx, s.transport, s.token[:], s.hub, opFin, s.nextUp, 0, nil, nil)
		if !errors.Is(err, errPoll) {
			return err
		}
	}
}
func (s *Stream) Close() error {
	s.once.Do(func() {
		s.cancel()
		if s.lanes != nil {
			s.lanes.close()
		}
		// Serialize with Read/Write before waiting: no worker can be added after Wait.
		s.readMu.Lock()
		s.writeMu.Lock()
		if s.flushTimer != nil {
			s.flushTimer.Stop()
		}
		s.small = nil
		s.workers.Wait()
		s.writeMu.Unlock()
		s.readMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = s.client.request(ctx, s.token[:], s.hub, opClose, 0, 0, nil)
	})
	return nil
}

// pipelineDepth uses observed full-exchange duration, not a pure RTT estimate.
// Ignore cooling/unknown paths and prefer the fastest measured usable path.
// Four slots stay the low-latency default; high delay can use the existing
// eight-record wire window. This is bounded tuning, not a bandwidth estimator.
func (c *Client) pipelineDepth() int {
	if c.Pipeline == 4 || c.Pipeline == window {
		return c.Pipeline
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.AutoTune && c.Adaptive {
		return c.pipelineTargetLocked(now)
	}
	fastest := time.Duration(0)
	for _, p := range c.paths {
		if p.latency <= 0 || now.Before(p.retryAt) {
			continue
		}
		if fastest == 0 || p.latency < fastest {
			fastest = p.latency
		}
	}
	if fastest >= 25*time.Millisecond {
		return window
	}
	return 4
}

// A measured usable alternative permits a bounded earlier retry of session-
// scoped operations. Open keeps the full setup budget; idle poll wait is chosen
// below this attempt budget. Unknown/cooling alternatives cannot shorten it.
func (c *Client) attemptBudget(selected int, op byte) time.Duration {
	budget := c.AttemptTimeout
	if budget <= 0 {
		budget = 3 * time.Second
	}
	if op == opOpen || op == opOpenExtended {
		return budget
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	fastest := time.Duration(0)
	for i, p := range c.paths {
		if i == selected || p.latency <= 0 || now.Before(p.retryAt) {
			continue
		}
		if fastest == 0 || p.latency < fastest {
			fastest = p.latency
		}
	}
	if fastest > 0 {
		budget = min(budget, max(250*time.Millisecond, 4*fastest))
	}
	return budget
}
