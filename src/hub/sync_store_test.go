package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"hash/maphash"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openTestStore(t *testing.T, workspacePath, statePath string) *syncStore {
	t.Helper()
	work, err := os.OpenRoot(workspacePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { work.Close() })
	state, err := os.OpenRoot(statePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { state.Close() })
	return &syncStore{workspaces: &workspaces{root: work, path: workspacePath}, state: state, seed: maphash.MakeSeed()}
}

func TestResumePublicationAfterPartialApply(t *testing.T) {
	workspacePath, statePath := t.TempDir(), t.TempDir()
	store := openTestStore(t, workspacePath, statePath)
	key := syncKey{"4eea0e98-3532-4d5a-952f-4ac71b16ca02", "pilot"}
	if _, _, err := store.create(key); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	contents := []string{"Процедура Проверка()\nКонецПроцедуры\n", "<Configuration/>"}
	paths := []string{"CommonModules/Пилот/Ext/Module.bsl", "Configuration.xml"}
	var changes []syncChange
	for i, name := range paths {
		changes = append(changes, syncChange{Path: name, Action: "add",
			Size: int64(len(contents[i])), SHA256: hexDigest(sha256.Sum256([]byte(contents[i])))})
	}
	revision := int64(0)
	req := planRequest{Project: key.project, BaseRevision: &revision, Changes: changes}
	plan, err := store.plan(ctx, key, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.receive(ctx, key, plan.PlanID, paths[0], strings.NewReader("corrupt")); !errors.Is(err, errContent) {
		t.Fatalf("corrupt stage accepted: %v", err)
	}
	if err := store.receive(ctx, key, plan.PlanID, paths[0], strings.NewReader(contents[0])); err != nil {
		t.Fatal(err)
	}

	store = openTestStore(t, workspacePath, statePath)
	repeated, err := store.plan(ctx, key, req)
	if err != nil || repeated.PlanID != plan.PlanID || len(repeated.Upload) != 1 || repeated.Upload[0] != paths[1] {
		t.Fatalf("unexpected resumed plan: %+v, %v", repeated, err)
	}
	if err := store.receive(ctx, key, plan.PlanID, paths[1], strings.NewReader(contents[1])); err != nil {
		t.Fatal(err)
	}
	state, err := store.load(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.prepareCommit(ctx, key, state); err != nil {
		t.Fatal(err)
	}
	state.Applying = true
	if err := store.save(key, state); err != nil {
		t.Fatal(err)
	}
	repo, err := store.openProject(key)
	if err != nil {
		t.Fatal(err)
	}
	err = store.applyChange(repo, key, *state.Plan, 0, state.Plan.Changes[0])
	repo.Close()
	if err != nil {
		t.Fatal(err)
	}

	restarted := openTestStore(t, workspacePath, statePath)
	state, err = restarted.load(key)
	if err != nil || !state.Applying || state.Revision != 0 {
		t.Fatalf("publication journal missing: %+v, %v", state, err)
	}
	state, err = restarted.publish(key, state)
	if err != nil || state.Applying || state.Revision != 1 || state.LastPlanID != plan.PlanID {
		t.Fatalf("publication did not resume: %+v, %v", state, err)
	}
	for i, name := range paths {
		got, err := os.ReadFile(filepath.Join(workspacePath, key.dir(), name))
		if err != nil || string(got) != contents[i] {
			t.Fatalf("%s: unexpected published file (%v)", name, err)
		}
	}
	repeated, err = restarted.plan(ctx, key, req)
	if err != nil || repeated.PlanID != plan.PlanID || len(repeated.Upload) != 0 {
		t.Fatalf("lost commit response cannot be replayed: %+v, %v", repeated, err)
	}
	removal := []syncChange{{Path: paths[0], Action: "delete", PreviousSHA256: strings.Repeat("a", 64)}}
	revision = state.Revision
	if _, err := restarted.plan(ctx, key, planRequest{key.project, &revision, removal}); !errors.Is(err, errSyncConflict) {
		t.Fatalf("delete accepted a different previous hash: %v", err)
	}
}

func TestSyncUploadLimits(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, item := range []syncChange{
		{Path: "Module.bsl", Action: "add", Size: maxModuleBytes, SHA256: hash},
		{Path: "Configuration.xml", Action: "add", Size: maxXMLBytes, SHA256: hash},
	} {
		if err := validateChanges([]syncChange{item}); err != nil {
			t.Fatalf("file at the size limit was rejected: %v", err)
		}
	}
	for _, item := range []syncChange{
		{Path: "Данные.DT", Action: "add", Size: 4, SHA256: hash},
		{Path: "Данные.DT.xml", Action: "add", Size: 4, SHA256: hash},
		{Path: "Module.bsl", Action: "add", Size: maxModuleBytes + 1, SHA256: hash},
		{Path: "Configuration.xml", Action: "add", Size: maxXMLBytes + 1, SHA256: hash},
		{Path: "Configuration.xml", Action: "delete"},
	} {
		if err := validateChanges([]syncChange{item}); err == nil {
			t.Fatalf("unexpectedly accepted %+v", item)
		}
	}
}
