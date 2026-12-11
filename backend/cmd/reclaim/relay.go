package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// relay forwards TCP for every directed link. Cutting a link closes its listener's
// existing connections and refuses new ones: a genuine network failure for both
// ends (§15). The control API listens on loopback and requires the token in
// <dir>/run/relay.token (written by 'reclaim local up').
type relay struct {
	mu    sync.Mutex
	cut   map[int]bool
	conns map[int]map[net.Conn]struct{}
}

func (r *relay) track(port int, c net.Conn, add bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conns[port] == nil {
		r.conns[port] = map[net.Conn]struct{}{}
	}
	if add {
		r.conns[port][c] = struct{}{}
	} else {
		delete(r.conns[port], c)
	}
}

func (r *relay) setCut(ports []int, v bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range ports {
		if v {
			r.cut[p] = true
			for c := range r.conns[p] {
				_ = c.Close()
			}
		} else {
			delete(r.cut, p)
		}
	}
}

func (r *relay) isCut(p int) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.cut[p] }

func (r *relay) serve(rt Route) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", rt.Listen))
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if r.isCut(rt.Listen) {
				_ = c.Close()
				continue
			}
			go r.pipe(rt, c)
		}
	}()
	return nil
}

func (r *relay) pipe(rt Route, c net.Conn) {
	up, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rt.Target))
	if err != nil {
		_ = c.Close()
		return
	}
	r.track(rt.Listen, c, true)
	r.track(rt.Listen, up, true)
	defer func() {
		r.track(rt.Listen, c, false)
		r.track(rt.Listen, up, false)
		_ = c.Close()
		_ = up.Close()
	}()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

func cmdRelay(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	dir := fs.String("dir", "deploy", "deployment directory")
	_ = fs.Parse(args)
	tok, err := os.ReadFile(filepath.Join(layout{*dir}.run(), "relay.token"))
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(tok))
	r := &relay{cut: map[int]bool{}, conns: map[int]map[net.Conn]struct{}{}}
	for _, rt := range Routes() {
		if err := r.serve(rt); err != nil {
			return fmt.Errorf("relay %s->%s: %w", rt.Src, rt.Dst, err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /cut", func(w http.ResponseWriter, q *http.Request) {
		if subtle.ConstantTimeCompare([]byte(q.Header.Get("X-Relay-Token")), []byte(token)) != 1 {
			http.Error(w, "forbidden", 403)
			return
		}
		var in struct {
			Ports []int `json:"ports"`
			Cut   bool  `json:"cut"`
		}
		if err := json.NewDecoder(q.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		r.setCut(in.Ports, in.Cut)
		log.Printf("relay: cut=%v ports=%v", in.Cut, in.Ports)
		w.WriteHeader(204)
	})
	log.Printf("relay: %d links, control on 127.0.0.1:%d", len(Routes()), PortRelayCtl)
	return http.ListenAndServe(fmt.Sprintf("127.0.0.1:%d", PortRelayCtl), mux)
}

var errRelayDown = errors.New("relay is not running (start the local profile with 'reclaim local up')")
