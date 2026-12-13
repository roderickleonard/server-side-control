package system

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type pm2JListEntry struct {
	Name  string `json:"name"`
	PMID  int    `json:"pm_id"`
	PID   int    `json:"pid"`
	Monit struct {
		Memory int64   `json:"memory"`
		CPU    float64 `json:"cpu"`
	} `json:"monit"`
	Env struct {
		Status      string `json:"status"`
		Uptime      int64  `json:"pm_uptime"`
		RestartTime int    `json:"restart_time"`
		ExecMode    string `json:"exec_mode"`
		Cwd         string `json:"pm_cwd"`
		NodeVersion string `json:"node_version"`
	} `json:"pm2_env"`
}

// ParsePM2JList turns `pm2 jlist` output into PM2Process values. PM2 may print
// banners or update notices before the JSON array, so parsing starts at the
// first line that opens the array.
func ParsePM2JList(user string, output string) ([]PM2Process, error) {
	payload := strings.TrimSpace(output)
	if payload == "" {
		return []PM2Process{}, nil
	}
	var entries []pm2JListEntry
	decodeErr := fmt.Errorf("pm2 jlist returned no JSON array")
	for candidate := payload; ; {
		if strings.HasPrefix(candidate, "[") {
			if err := json.Unmarshal([]byte(candidate), &entries); err == nil {
				decodeErr = nil
				break
			} else {
				decodeErr = fmt.Errorf("decode pm2 jlist: %w", err)
			}
		}
		index := strings.Index(candidate, "\n[")
		if index < 0 {
			break
		}
		candidate = candidate[index+1:]
	}
	if decodeErr != nil {
		return nil, decodeErr
	}
	processes := make([]PM2Process, 0, len(entries))
	for _, entry := range entries {
		execMode := strings.TrimSuffix(entry.Env.ExecMode, "_mode")
		processes = append(processes, PM2Process{
			User:        user,
			ID:          entry.PMID,
			Name:        entry.Name,
			Status:      entry.Env.Status,
			PID:         entry.PID,
			CPU:         entry.Monit.CPU,
			MemoryBytes: entry.Monit.Memory,
			Restarts:    entry.Env.RestartTime,
			UptimeSince: entry.Env.Uptime,
			ExecMode:    execMode,
			Cwd:         entry.Env.Cwd,
			NodeVersion: entry.Env.NodeVersion,
		})
	}
	sort.SliceStable(processes, func(i, j int) bool { return processes[i].ID < processes[j].ID })
	return processes, nil
}
