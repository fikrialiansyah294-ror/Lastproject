package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type Hit struct {
	URL    string `json:"url"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Size   int    `json:"size"`
	Server string `json:"server"`
	Allow  string `json:"allow"`
}

func main() {
	var target string
	fmt.Scanln(&target)
	if target == "" {
		os.Exit(1)
	}
	paths := []string{
		"/.git/config", "/.env", "/robots.txt", "/sitemap.xml", "/server-status",
		"/actuator/env", "/actuator/health", "/swagger-ui.html", "/phpinfo.php",
		"/.well-known/security.txt", "/admin", "/api", "/graphql", "/wp-login.php",
		"/backup.zip", "/config.json", "/.DS_Store", "/crossdomain.xml",
	}
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	out := []Hit{}
	sem := make(chan struct{}, 16)
	for _, p := range paths {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			req, _ := http.NewRequest("GET", strings.TrimRight(target, "/")+p, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
			req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9,id;q=0.8")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if resp.StatusCode == 404 || resp.StatusCode == 400 {
				return
			}
			mu.Lock()
			out = append(out, Hit{
				URL: target, Path: p, Status: resp.StatusCode, Size: len(body),
				Server: resp.Header.Get("Server"), Allow: resp.Header.Get("Allow"),
			})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(out)
	_ = url.PathEscape // keep import
}
