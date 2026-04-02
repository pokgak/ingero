package cli

import (
	"database/sql"
	"fmt"
	"log"
	"os"

	"github.com/spf13/cobra"

	"github.com/ingero-io/ingero/internal/store"
	_ "modernc.org/sqlite"
)

var (
	mergeInputs []string
	mergeOutput string
)

var mergeCmd = &cobra.Command{
	Use:   "merge",
	Short: "Merge multiple per-node databases into one",
	Long: `Combine events, aggregates, sessions, and causal chains from multiple
per-node ingero databases into a single unified database for cross-node
investigation.

Each source database must have been created with --node (or auto-detected
hostname). The output database preserves node attribution on all rows.

Example:
  ingero merge --db node1.db --db node2.db -o merged.db
  ingero explain --db merged.db --since 30m`,

	RunE: mergeRunE,
}

func init() {
	mergeCmd.Flags().StringSliceVar(&mergeInputs, "db", nil, "input database paths (at least 2)")
	mergeCmd.Flags().StringVarP(&mergeOutput, "output", "o", "ingero-merged.db", "output database path")

	rootCmd.AddCommand(mergeCmd)
}

func mergeRunE(cmd *cobra.Command, args []string) error {
	if len(mergeInputs) < 2 {
		return fmt.Errorf("at least 2 input databases required via --db")
	}

	if _, err := os.Stat(mergeOutput); err == nil {
		return fmt.Errorf("output %q already exists — remove it first or choose a different path", mergeOutput)
	}

	// Create output store (initializes schema with node columns).
	outStore, err := store.New(mergeOutput)
	if err != nil {
		return fmt.Errorf("creating output database: %w", err)
	}
	defer outStore.Close()

	for _, dbPath := range mergeInputs {
		log.Printf("merging %s ...", dbPath)
		if err := mergeOneDB(outStore, dbPath); err != nil {
			return fmt.Errorf("merging %s: %w", dbPath, err)
		}
	}

	log.Printf("merged %d databases into %s", len(mergeInputs), mergeOutput)
	return nil
}

// mergeOneDB copies all data from a source database into the output store.
// Uses ATTACH DATABASE for efficient cross-database INSERT ... SELECT.
func mergeOneDB(outStore *store.Store, srcPath string) error {
	db := outStore.DB()
	if db == nil {
		return fmt.Errorf("output store has no DB handle")
	}

	// Detect node name from source sessions table.
	nodeName, err := detectNodeName(srcPath)
	if err != nil {
		return fmt.Errorf("detecting node name: %w", err)
	}
	if nodeName == "" {
		log.Printf("  warning: %s has no node name in sessions — using filename", srcPath)
		nodeName = srcPath
	}
	log.Printf("  node: %s", nodeName)

	// ATTACH the source DB.
	_, err = db.Exec("ATTACH DATABASE ? AS src", srcPath)
	if err != nil {
		return fmt.Errorf("attaching %s: %w", srcPath, err)
	}
	defer db.Exec("DETACH DATABASE src")

	// Copy events (re-generate IDs via AUTOINCREMENT, preserve node).
	res, err := db.Exec(`INSERT INTO events
		(timestamp, pid, tid, source, op, duration, gpu_id, arg0, arg1, ret_code, stack_hash, cgroup_id, node)
		SELECT timestamp, pid, tid, source, op, duration, gpu_id, arg0, arg1, ret_code, stack_hash, cgroup_id,
			CASE WHEN node != '' THEN node ELSE ? END
		FROM src.events`, nodeName)
	if err != nil {
		return fmt.Errorf("copying events: %w", err)
	}
	evtCount, _ := res.RowsAffected()

	// Copy stack traces (INSERT OR IGNORE — same hash = same stack).
	db.Exec(`INSERT OR IGNORE INTO stack_traces (hash, ips, frames)
		SELECT hash, ips, frames FROM src.stack_traces`)

	// Copy sessions.
	db.Exec(`INSERT INTO sessions
		(started_at, stopped_at, gpu_model, gpu_driver, cpu_model, cpu_cores, mem_total,
		 kernel, os_release, cuda_ver, python_ver, ingero_ver, pid_filter, flags, node)
		SELECT started_at, stopped_at, gpu_model, gpu_driver, cpu_model, cpu_cores, mem_total,
		 kernel, os_release, cuda_ver, python_ver, ingero_ver, pid_filter, flags,
		 CASE WHEN node != '' THEN node ELSE ? END
		FROM src.sessions`, nodeName)

	// Copy causal chains (composite PK: id + node, so no conflict across nodes).
	db.Exec(`INSERT OR IGNORE INTO causal_chains
		(id, detected_at, severity, summary, root_cause, explanation, recommendations,
		 cuda_op, cuda_p99_us, cuda_p50_us, tail_ratio, timeline, node)
		SELECT id, detected_at, severity, summary, root_cause, explanation, recommendations,
		 cuda_op, cuda_p99_us, cuda_p50_us, tail_ratio, timeline,
		 CASE WHEN node != '' THEN node ELSE ? END
		FROM src.causal_chains`, nodeName)

	// Copy aggregates.
	db.Exec(`INSERT OR IGNORE INTO event_aggregates
		(bucket, source, op, pid, count, stored, sum_dur, min_dur, max_dur, sum_arg0, node)
		SELECT bucket, source, op, pid, count, stored, sum_dur, min_dur, max_dur, sum_arg0,
		 CASE WHEN node != '' THEN node ELSE ? END
		FROM src.event_aggregates`, nodeName)

	// Copy system snapshots.
	db.Exec(`INSERT OR IGNORE INTO system_snapshots
		(timestamp, cpu_pct, mem_pct, mem_avail, swap_mb, load_avg)
		SELECT timestamp, cpu_pct, mem_pct, mem_avail, swap_mb, load_avg
		FROM src.system_snapshots`)

	// Copy process names (INSERT OR IGNORE — same PID across nodes may differ,
	// but for merged DBs the node column on events disambiguates).
	db.Exec(`INSERT OR IGNORE INTO process_names (pid, name, seen_at)
		SELECT pid, name, seen_at FROM src.process_names`)

	// Copy cgroup metadata.
	db.Exec(`INSERT OR IGNORE INTO cgroup_metadata
		(cgroup_id, container_id, cgroup_path, pod_name, namespace)
		SELECT cgroup_id, container_id, cgroup_path, pod_name, namespace
		FROM src.cgroup_metadata`)

	log.Printf("  copied %d events", evtCount)
	return nil
}

// detectNodeName reads the first session's node field from a database.
// Falls back to empty string if sessions table doesn't exist or has no node column.
func detectNodeName(dbPath string) (string, error) {
	db, err := sql.Open("sqlite", dbPath+"?mode=ro")
	if err != nil {
		return "", err
	}
	defer db.Close()
	db.Exec("PRAGMA busy_timeout = 3000")

	var node string
	err = db.QueryRow("SELECT node FROM sessions ORDER BY started_at DESC LIMIT 1").Scan(&node)
	if err != nil {
		// Old DB without node column — try hostname from kernel field.
		return "", nil
	}
	return node, nil
}

