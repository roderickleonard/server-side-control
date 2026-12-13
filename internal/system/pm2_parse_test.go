package system

import "testing"

func TestParsePM2JListReadsProcesses(t *testing.T) {
	output := `[{"name":"api","pm_id":1,"pid":4321,"monit":{"memory":52428800,"cpu":3.5},"pm2_env":{"status":"online","pm_uptime":1700000000000,"restart_time":2,"exec_mode":"fork_mode","pm_cwd":"/home/app/api","node_version":"20.11.0"}},
{"name":"web","pm_id":0,"pid":0,"monit":{"memory":0,"cpu":0},"pm2_env":{"status":"stopped","exec_mode":"cluster_mode"}}]`
	processes, err := ParsePM2JList("app", output)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(processes) != 2 {
		t.Fatalf("expected 2 processes, got %d", len(processes))
	}
	if processes[0].Name != "web" || processes[0].ExecMode != "cluster" || processes[0].Status != "stopped" {
		t.Fatalf("unexpected first process: %+v", processes[0])
	}
	api := processes[1]
	if api.User != "app" || api.PID != 4321 || api.MemoryBytes != 52428800 || api.Restarts != 2 || api.ExecMode != "fork" || api.NodeVersion != "20.11.0" {
		t.Fatalf("unexpected api process: %+v", api)
	}
}

func TestParsePM2JListSkipsBanner(t *testing.T) {
	output := "[PM2] Spawning PM2 daemon with pm2_home=/home/app/.pm2\n>>>> $ pm2 update\n[]"
	processes, err := ParsePM2JList("app", output)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(processes) != 0 {
		t.Fatalf("expected no processes, got %d", len(processes))
	}
}

func TestParsePM2JListEmptyOutput(t *testing.T) {
	processes, err := ParsePM2JList("app", "  ")
	if err != nil || len(processes) != 0 {
		t.Fatalf("expected empty result, got %v %v", processes, err)
	}
}

func TestParsePM2JListRejectsGarbage(t *testing.T) {
	if _, err := ParsePM2JList("app", "[PM2] Spawning PM2 daemon\nnot json"); err == nil {
		t.Fatal("expected an error for output without a JSON array")
	}
}
