package repo

import (
	"path/filepath"
	"testing"

	"go-backend/internal/store/model"
)

func TestInboundFirewallMigrationAndBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	k := model.NodeKernel{NodeID: 1, KernelType: "xray", Enabled: 1}
	if err := r.CreateNodeKernel(&k); err != nil {
		t.Fatal(err)
	}
	in := model.NodeInbound{KernelID: k.ID, NodeID: 1, Name: "legacy", Protocol: "vless", Port: 8443, Enabled: 1, UploadBytes: 123}
	if err := r.CreateNodeInbound(&in); err != nil {
		t.Fatal(err)
	}
	if err := r.DB().Exec("ALTER TABLE node_inbound DROP COLUMN auto_firewall").Error; err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	legacy, err := r.GetNodeInbound(in.ID)
	if err != nil || legacy == nil || legacy.AutoFirewall != 0 || legacy.UploadBytes != 123 || legacy.Enabled != 1 || legacy.Port != 8443 {
		t.Fatalf("migration changed the existing inbound: %+v, %v", legacy, err)
	}
	before, err := r.ExportPartial([]string{"inbounds"})
	if err != nil {
		t.Fatal(err)
	}
	legacy.AutoFirewall, legacy.Enabled = 1, 0
	if err := r.SaveNodeInbound(legacy); err != nil {
		t.Fatal(err)
	}
	if err := r.UpdateNodeKernelFields(k.ID, map[string]any{"enabled": 0}); err != nil {
		t.Fatal(err)
	}
	backup, err := r.ExportPartial([]string{"inbounds"})
	if err != nil {
		t.Fatal(err)
	}
	dest, err := Open(filepath.Join(t.TempDir(), "restore.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	for _, snapshot := range []*BackupData{backup, before, backup} {
		if _, err := dest.Import(snapshot, []string{"inbounds"}); err != nil {
			t.Fatal(err)
		}
		want, enabled := 1, 0
		if snapshot == before {
			want, enabled = 0, 1
		}
		got, err := dest.GetNodeInbound(in.ID)
		if err != nil || got == nil || got.AutoFirewall != want || got.Enabled != enabled {
			t.Fatalf("restored inbound lost firewall preference or activation state: %+v, %v", got, err)
		}
		gotKernel, err := dest.GetNodeKernel(k.ID)
		if err != nil || gotKernel == nil || gotKernel.Enabled != enabled {
			t.Fatalf("restored kernel activation state: %+v, %v", gotKernel, err)
		}
	}
}
