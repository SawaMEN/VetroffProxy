// Package congestion selects sender-side policies for outer connections only.
package congestion

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrManaged     = errors.New("Necko owns congestion control; use auto profiles or a native engine")
	ErrTCP         = errors.New("unknown TCP congestion profile")
	ErrUnavailable = errors.New("TCP congestion profile unavailable or not permitted on this host")
	ErrQUIC        = errors.New("unsupported QUIC congestion profile for this backend")
	ErrRate        = errors.New("Brutal requires a whole number of Mbps from 1 to 10000, e.g. brutal:20")
	ErrNoQUIC      = errors.New("QUIC congestion requires HTTP/3 or VAT")
	ErrNoTCP       = errors.New("TCP congestion requires a TCP carrier or HTTP/2 fallback")
)

// Profile is safe to show in a local selector. Available describes the local
// kernel or compiled QUIC backends, not the capabilities of a remote server.
type Profile struct {
	Transport      string   `json:"transport"`
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Recommendation string   `json:"recommendation"`
	Available      bool     `json:"available"`
	RequiresMbps   bool     `json:"requires_mbps,omitempty"`
	Backends       []string `json:"backends,omitempty"`
}

type entry struct {
	id, name          string
	en, hint, ru, tip string
	backends          []string
}

var tcp = []entry{
	{"auto", "Auto",
		"Uses the operating system's TCP policy.", "Start here. Keep this setting if speed and latency are satisfactory.",
		"Система сама выбирает алгоритм TCP.", "Начните с этого режима. Оставьте его, если скорость и задержка вас устраивают.", nil},
	{"bbr", "BBR",
		"Estimates bottleneck bandwidth and round-trip time. The kernel determines the BBR version.", "Try on a long route or a mobile link with occasional losses. Compare latency during an upload.",
		"Оценивает пропускную способность канала и время прохождения пакетов. Версия BBR зависит от ядра.", "Попробуйте на мобильном интернете с потерями или при далёком сервере. Сравните пинг во время отправки файла.", nil},
	{"bbr3", "BBRv3 (bbr3)",
		"Requires the kernel to register the exact name bbr3.", "Use only if listed as available. Some kernels expose BBRv3 under bbr instead.",
		"Требует отдельного алгоритма с именем bbr3 в ядре.", "Выбирайте, если он доступен. Некоторые ядра предоставляют BBRv3 под общим именем bbr.", nil},
	{"cubic", "CUBIC",
		"Grows the send window along a cubic curve and reduces it on congestion.", "A good baseline on stable Wi-Fi and wired broadband. Compare with BBR on distant routes.",
		"Увеличивает окно отправки по кубической кривой и уменьшает его при перегрузке.", "Подходит для стабильного Wi-Fi и проводной сети. На дальних маршрутах сравните с BBR.", nil},
	{"reno", "Reno",
		"Grows the window linearly after startup and cuts it on loss.", "Use as a reference for compatibility tests. Recovery can be slow on high-delay paths.",
		"После разгона наращивает окно линейно и сокращает его при потерях.", "Подходит для проверки совместимости. На дальних линиях скорость после потерь может восстанавливаться медленно.", nil},
	{"vegas", "Vegas",
		"Uses rising round-trip time to detect queues early.", "Try when calls stutter during transfers. Other flows may take more bandwidth.",
		"Замечает рост очереди по увеличению задержки и раньше снижает темп отправки.", "Попробуйте, если звонки прерываются при загрузке канала. Соседние потоки могут занять больше полосы.", nil},
	{"westwood", "Westwood+",
		"Estimates available bandwidth from acknowledgments after losses.", "Try on lossy wireless links. Compare with the default if the return channel is busy.",
		"По подтверждениям оценивает доступную полосу и корректирует окно после потерь.", "Попробуйте при потерях в беспроводной сети. Если обратный канал занят, сравните с режимом «Авто».", nil},
	{"htcp", "H-TCP",
		"Accelerates window growth as time passes since the last congestion event.", "Test on fast, long-distance links with large transfers. Watch for queues.",
		"Ускоряет рост окна по мере того, как проходит время с последней перегрузки.", "Для крупных передач по быстрому дальнему каналу. Следите за задержкой под нагрузкой.", nil},
}

var quic = []entry{
	{"auto", "Auto",
		"Keeps the QUIC stack's default. Neqo uses CUBIC and quic-go uses NewReno.", "Recommended for everyday use and when switching between builds.",
		"Сохраняет штатный алгоритм QUIC. В Neqo это CUBIC, в quic-go — NewReno.", "Рекомендуется для повседневной работы и при смене сборки.", []string{"neqo", "quic-go"}},
	{"cubic", "CUBIC",
		"Uses classic slow start followed by cubic window growth.", "Keep for stable broadband and sustained transfers on Neqo.",
		"После классического разгона окно растёт по кубической кривой.", "Для стабильной сети и длительных передач через Neqo.", []string{"neqo"}},
	{"cubic-hystart", "CUBIC + HyStart++",
		"Exits rapid startup based on increases in round-trip time.", "Try first if latency spikes at the start of downloads or calls on shared Wi-Fi.",
		"Следит за ростом задержки при разгоне и раньше переходит к плавному увеличению окна.", "Попробуйте первым, если в начале загрузки на общем Wi-Fi скачет пинг или прерывается звонок.", []string{"neqo"}},
	{"cubic-search", "CUBIC + SEARCH",
		"Ends fast startup when the measured delivery rate levels off.", "Test on a long route with large transfers. Variable mobile throughput can end startup early.",
		"Завершает быстрый разгон, когда скорость доставки перестаёт расти.", "Попробуйте для крупных передач на дальнем маршруте. В нестабильной мобильной сети разгон может закончиться рано.", []string{"neqo"}},
	{"newreno", "NewReno",
		"Uses classic slow start and linear growth in congestion avoidance.", "Use as a baseline across both QUIC implementations. Losses can reduce throughput.",
		"Сочетает классический разгон с линейным ростом окна после него.", "Удобен для сравнения обеих реализаций QUIC. При потерях скорость может снижаться.", []string{"neqo", "quic-go"}},
	{"newreno-hystart", "NewReno + HyStart++",
		"Detects queue growth during startup, then uses NewReno.", "Try on a narrow shared channel if short transfers interfere with a game or call.",
		"Ограничивает разгон при росте задержки, затем применяет NewReno.", "Попробуйте на узком общем канале, если короткие передачи мешают игре или звонку.", []string{"neqo"}},
	{"newreno-search", "NewReno + SEARCH",
		"Detects a plateau in delivery rate before switching to linear growth.", "Compare with CUBIC + SEARCH when sharing a long link with other users.",
		"По скорости доставки определяет момент перехода от разгона к линейному росту окна.", "Сравните с CUBIC + SEARCH на дальнем канале, которым пользуются несколько человек.", []string{"neqo"}},
	{"bbr", "BBR",
		"Estimates bottleneck bandwidth and minimum RTT to control pacing and the send window.", "Start here on a long route or a mobile link with occasional losses.",
		"Измеряет скорость доставки и минимальную задержку, регулирует темп и объём данных в пути.", "Первый вариант для дальнего сервера и мобильной сети с потерями. Сравните с «Авто» под нагрузкой.", []string{"neqo", "quic-go"}},
	{"bbr-conservative", "BBR · Conservative",
		"Probes for extra capacity more gently and keeps a smaller window.", "Try on a shared network if calls or games suffer during downloads.",
		"Плавнее проверяет запас пропускной способности и держит меньше данных в пути.", "Попробуйте на общем Wi-Fi, если во время загрузки растёт пинг в играх или прерываются звонки.", []string{"neqo", "quic-go"}},
	{"bbr-aggressive", "BBR · Aggressive",
		"Uses a faster startup and a larger window.", "Try for long transfers on a dedicated link. Watch for queues and increased latency.",
		"Быстрее разгоняется и держит больше данных в пути.", "Для крупных файлов на выделенной линии. На общем канале может увеличить задержку у других пользователей.", []string{"neqo", "quic-go"}},
	{"brutal", "Brutal",
		"Paces each QUIC connection at a target rate with up to 25% extra to compensate for loss.", "Set 1–10000 Mbps, e.g. brutal:20. Start below sustained upload capacity. Avoid on shared links.",
		"Поддерживает заданную скорость каждого соединения. Для компенсации потерь может отправлять до 25% сверх цели.", "Укажите 1–10000 Мбит/с, например brutal:20. Начните ниже устойчивой скорости отдачи. Избегайте на общем канале.", []string{"neqo", "quic-go"}},
	{"brutal-fixed", "Brutal · Fixed",
		"Paces at the configured rate without extra loss compensation.", "Set 1–10000 Mbps, e.g. brutal-fixed:20. Useful when you want predictable bandwidth per connection.",
		"Задаёт темп отправки без дополнительной компенсации потерь.", "Для предсказуемой нагрузки на одно соединение. Укажите 1–10000 Мбит/с, например brutal-fixed:20.", []string{"neqo", "quic-go"}},
	{"vegas", "QUIC Vegas",
		"Adjusts the window using the estimated queue size and round-trip delay.", "Try on a narrow shared channel. Competing flows can take bandwidth.",
		"По росту задержки оценивает очередь и меняет окно отправки.", "Для узкого канала со звонками и играми. При конкуренции с другими потоками скорость может снизиться.", []string{"neqo", "quic-go"}},
	{"prague", "Prague",
		"Uses ECN congestion marks. quic-go falls back to NewReno when ECN is unavailable.", "Test on an L4S network with native UDP sockets. Avoid for host-provided connected UDP sockets.",
		"Учитывает метки перегрузки ECN. Без поддержки ECN библиотека quic-go переходит на NewReno.", "Для проверки сети с L4S и штатным UDP-сокетом. Для сокетов, переданных приложением, выберите NewReno.", []string{"quic-go"}},
}

// Canonical keeps the zero value fully equivalent to an explicit auto.
func Canonical(id string) string {
	if id == "auto" {
		return ""
	}
	return id
}

func requiresMbps(id string) bool { return id == "brutal" || id == "brutal-fixed" }

func ValidateQUIC(id, backend string) error {
	if Canonical(id) == "" {
		return nil
	}
	name, raw, hasRate := strings.Cut(id, ":")
	if requiresMbps(name) {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 10000 || strconv.Itoa(n) != raw {
			return ErrRate
		}
		id = name
	} else if hasRate {
		return ErrQUIC
	}
	for _, p := range quic {
		if p.id == id && slices.Contains(p.backends, backend) {
			return nil
		}
	}
	return ErrQUIC
}

// Profiles probes only unconnected TCP sockets. No request or DNS query is made.
func Profiles(lang string, backends []string) []Profile {
	result := make([]Profile, 0, len(tcp)+len(quic))
	add := func(kind string, e entry, ok bool) {
		p := Profile{Transport: kind, RequiresMbps: kind == "quic" && requiresMbps(e.id), ID: e.id, Name: e.name, Description: e.en, Recommendation: e.hint, Available: ok, Backends: slices.Clone(e.backends)}
		if lang == "ru" {
			p.Description, p.Recommendation = e.ru, e.tip
			if e.id == "auto" {
				p.Name = "Авто"
			}
		}
		result = append(result, p)
	}
	for _, e := range tcp {
		add("tcp", e, ValidateTCP(e.id) == nil)
	}
	for _, e := range quic {
		ok := slices.ContainsFunc(backends, func(b string) bool { return slices.Contains(e.backends, b) })
		add("quic", e, ok)
	}
	return result
}
