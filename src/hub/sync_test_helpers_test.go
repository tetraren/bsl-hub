package main

import (
	"context"
	"time"
)

func (i *syncIndexer) reconcileNow(ctx context.Context, k syncKey, periodic bool, folders map[string]string) {
	if i.prepareProject(ctx, k, periodic, folders) {
		i.buildProject(ctx, k)
	}
}

func (i *syncIndexer) reconcileAllNow(ctx context.Context) {
	i.scanProjects(ctx)
	projects, _ := i.takeProjects(time.Now())
	folders, _ := i.analyzer.registered(ctx)
	for k := range projects {
		i.reconcileNow(ctx, k, true, folders)
	}
}
