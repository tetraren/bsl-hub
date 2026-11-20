package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestPreviewIncludesCatalogMetadataAndKeepsModules(t *testing.T) {
	const owner = "4eea0e98-3532-4d5a-952f-4ac71b16ca02"
	const project = "testbsl"
	const catalog = "Catalogs/Номенклатура.xml"
	const form = "Catalogs/Номенклатура/Forms/ФормаЭлемента/Ext/Form.xml"
	const module = "Documents/Поступление/Ext/ObjectModule.bsl"
	base := t.TempDir()
	write := func(relative string) {
		t.Helper()
		name := filepath.Join(base, owner, project, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(name), 0750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{catalog, form, module, ".git/ignored.xml", "Catalogs/export.dt.xml"} {
		write(name)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	store := &workspaces{root: root, path: base}
	small, err := store.preview(t.Context(), owner, project)
	if err != nil || small.FilesTruncated || len(small.Files) != 3 || !slices.Contains(small.Files, catalog) ||
		!slices.Contains(small.Files, form) || !slices.Contains(small.Files, module) {
		t.Fatalf("unexpected preview: %+v, %v", small, err)
	}
	if _, err := store.modulePath(owner, project, catalog); err == nil {
		t.Fatal("catalog XML was treated as a BSL module")
	}
	for n := 0; n < maxPreviewFiles; n++ {
		write(fmt.Sprintf("Catalogs/Metadata-%02d.xml", n))
	}
	large, err := store.preview(t.Context(), owner, project)
	if err != nil || !large.FilesTruncated || len(large.Files) != maxPreviewFiles || !slices.Contains(large.Files, module) {
		t.Fatalf("unexpected bounded preview: %+v, %v", large, err)
	}
}
