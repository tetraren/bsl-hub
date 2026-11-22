package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"
)

type directorySecrets struct {
	ClientID      string `json:"clientId"`
	ClientSecret  string `json:"clientSecret"`
	WebhookSecret string `json:"webhookSecret"`
}

type directory struct {
	api        string
	secrets    directorySecrets
	client     *http.Client
	workspaces *workspaces
	analyzer   *analyzer
	wakeup     chan struct{}
	jobs       runningJobs
	syncIndex  *syncIndexer
}

type job struct {
	owner  string
	cancel context.CancelFunc
}

type runningJobs struct {
	mu   sync.Mutex
	jobs map[*job]struct{}
}

func (j *runningJobs) start(ctx context.Context, owner string) (context.Context, func()) {
	return j.startFor(ctx, owner, 35*time.Second)
}

func (j *runningJobs) startFor(ctx context.Context, owner string, budget time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	task := &job{owner, cancel}
	j.mu.Lock()
	if j.jobs == nil {
		j.jobs = make(map[*job]struct{})
	}
	j.jobs[task] = struct{}{}
	j.mu.Unlock()
	return ctx, func() {
		cancel()
		j.mu.Lock()
		delete(j.jobs, task)
		j.mu.Unlock()
	}
}

func (j *runningJobs) cancelInactive(active map[string]bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for task := range j.jobs {
		if !active[task.owner] {
			task.cancel()
		}
	}
}

func (d *directory) roster(ctx context.Context) (map[string]bool, error) {
	const pageSize = 32
	const maxUsers = 1024
	active := make(map[string]bool)
	pages := 1
	total := 0
	for page := 1; page <= pages; page++ {
		query := url.Values{"owner": {organization}, "p": {strconv.Itoa(page)}, "pageSize": {strconv.Itoa(pageSize)}, "sortField": {"name"}, "sortOrder": {"ascend"}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.api+"/get-users?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}
		req.SetBasicAuth(d.secrets.ClientID, d.secrets.ClientSecret)
		resp, err := d.client.Do(req)
		if err != nil {
			return nil, err
		}
		var result struct {
			Status string `json:"status"`
			Total  *int   `json:"data2"`
			Data   []struct {
				Owner     string `json:"owner"`
				ID        string `json:"id"`
				Forbidden *bool  `json:"isForbidden"`
				Deleted   *bool  `json:"isDeleted"`
			} `json:"data"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&result)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || err != nil || result.Status != "ok" || result.Total == nil ||
			*result.Total < 0 || *result.Total > maxUsers {
			return nil, errors.New("Casdoor directory response unavailable or over limit")
		}
		if page == 1 {
			total = *result.Total
			pages = (total + pageSize - 1) / pageSize
		}
		expected := min(pageSize, total-(page-1)*pageSize)
		if *result.Total != total || len(result.Data) != expected {
			return nil, errors.New("Casdoor directory changed during pagination")
		}
		for _, user := range result.Data {
			if user.Owner != organization || !subjectPattern.MatchString(user.ID) || user.Forbidden == nil || user.Deleted == nil {
				return nil, errors.New("unexpected directory identity")
			}
			if _, exists := active[user.ID]; exists {
				return nil, errors.New("duplicate directory identity")
			}
			active[user.ID] = !*user.Forbidden && !*user.Deleted
		}
	}
	return active, nil
}

func (d *directory) reconcile(ctx context.Context, reason string) {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	active, err := d.roster(ctx)
	if err != nil {
		log.Print("Casdoor directory refresh failed")
		return
	}
	if d.syncIndex != nil {
		d.syncIndex.setActive(active)
	}
	d.jobs.cancelInactive(active)
	total := 0
	for owner, enabled := range active {
		if enabled {
			total++
			if err := d.workspaces.ensureOwner(owner); err != nil {
				log.Print("workspace owner directory unavailable")
			}
		}
	}
	removed, err := d.analyzer.prune(ctx, d.workspaces, active)
	if err != nil {
		log.Print("workspace reconciliation will retry")
	}
	if reason == "webhook" || removed != 0 {
		log.Printf("directory refresh: source=%s enabled=%d indexes_released=%d", reason, total, removed)
	}
}

func (d *directory) run(ctx context.Context) {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	d.reconcile(ctx, "startup")
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.reconcile(ctx, "periodic")
		case <-d.wakeup:
			d.reconcile(ctx, "webhook")
		}
	}
}

// A webhook only requests a fresh directory read: retries or delayed events cannot change ACLs.
func (d *directory) webhook(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.secrets.WebhookSecret)) != 1 {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	var event struct {
		Action       string `json:"action"`
		Organization string `json:"organization"`
		Object       string `json:"object"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&event) != nil {
		http.Error(w, "Invalid event", http.StatusBadRequest)
		return
	}
	var target struct {
		Owner string `json:"owner"`
	}
	if event.Organization == "built-in" {
		_ = json.Unmarshal([]byte(event.Object), &target)
	}
	events := []string{"add-user", "update-user", "delete-user", "forbid-user", "unforbid-user", "upload-users"}
	if (event.Organization == organization || target.Owner == organization) && slices.Contains(events, event.Action) {
		select {
		case d.wakeup <- struct{}{}:
		default:
		}
	}
	w.WriteHeader(http.StatusOK)
}
