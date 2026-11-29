package main

import "sync"

// Prevent profile key/database cleanup until in-flight stream handlers exit.
type handlerGroup struct {
	mu      sync.Mutex
	closing bool
	wg      sync.WaitGroup
}

func (g *handlerGroup) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing {
		return false
	}
	g.wg.Add(1)
	return true
}
func (g *handlerGroup) leave() { g.wg.Done() }
func (g *handlerGroup) close() { g.mu.Lock(); g.closing = true; g.mu.Unlock(); g.wg.Wait() }
