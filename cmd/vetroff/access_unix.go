//go:build unix

package main

import (
	"encoding/json"
	"github.com/SawaMEN/VetroffProxy/internal/access"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

func watchAccess(c *access.Controller, path string, relay bool) func() {
	sighup := make(chan os.Signal, 1)
	sigusr1 := make(chan os.Signal, 1)
	done := make(chan struct{})
	finished := make(chan struct{})
	signal.Notify(sighup, syscall.SIGHUP)
	signal.Notify(sigusr1, syscall.SIGUSR1)
	go func() {
		defer close(finished)
		for {
			select {
			case <-done:
				return
			case <-sigusr1:
				data, _ := json.Marshal(c.Snapshot())
				log.Printf("access statistics: %s", data)
			case <-sighup:
				d, err := readAccessPolicy(path, relay)
				if err == nil {
					err = c.Replace(d)
				}
				if err != nil {
					log.Print("access reload rejected; previous policy retained")
				} else {
					log.Print("access policy reloaded")
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(sighup)
			signal.Stop(sigusr1)
			close(done)
			<-finished
		})
	}
}
