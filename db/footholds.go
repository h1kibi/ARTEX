package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// InternalNIC is one network interface or probed subnet reachable from a
// foothold. Source is "direct" for a real interface and "probed" for a subnet
// confirmed by a live response.
type InternalNIC struct {
	Iface  string `json:"iface"`
	CIDR   string `json:"cidr"`
	IP     string `json:"ip"`
	Source string `json:"source"`
}

// TaskFoothold is a task-owned pivot with its verified internal networks.
type TaskFoothold struct {
	ID           int64         `json:"id"`
	TaskID       int64         `json:"task_id"`
	AssetID      int64         `json:"asset_id"`
	Kind         string        `json:"kind"`
	Privilege    string        `json:"privilege"`
	InternalNICs []InternalNIC `json:"internal_nics"`
	PivotName    string        `json:"pivot_name"`
	State        string        `json:"state"`
	HealthNote   string        `json:"health_note"`
	SourceFactID *int64        `json:"source_fact_id,omitempty"`
	CreatedAt    time.Time     `json:"created_at,omitempty"`
	UpdatedAt    time.Time     `json:"updated_at,omitempty"`
}

const taskFootholdCols = `id, task_id, asset_id, kind, privilege, internal_nics,
 pivot_name, state, health_note, source_fact_id, created_at, updated_at`

func normalizeInternalNIC(nic InternalNIC) (InternalNIC, error) {
	nic.Iface = strings.TrimSpace(nic.Iface)
	nic.IP = strings.TrimSpace(nic.IP)
	nic.Source = strings.ToLower(strings.TrimSpace(nic.Source))
	if nic.Source != "direct" && nic.Source != "probed" {
		return InternalNIC{}, fmt.Errorf("internal nic source %q must be direct or probed", nic.Source)
	}
	cidr := strings.TrimSpace(nic.CIDR)
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return InternalNIC{}, fmt.Errorf("internal nic cidr %q: %w", cidr, err)
	}
	ones, _ := network.Mask.Size()
	if ones == 0 {
		return InternalNIC{}, fmt.Errorf("internal nic cidr %q is a default route", cidr)
	}
	if nic.IP != "" && net.ParseIP(nic.IP) == nil {
		return InternalNIC{}, fmt.Errorf("internal nic ip %q is invalid", nic.IP)
	}
	nic.CIDR = network.String()
	return nic, nil
}

func mergeInternalNICs(existing, incoming []InternalNIC) []InternalNIC {
	out := make([]InternalNIC, 0, len(existing)+len(incoming))
	index := make(map[string]int, len(existing)+len(incoming))
	add := func(nic InternalNIC) {
		if i, ok := index[nic.CIDR]; ok {
			out[i] = nic
			return
		}
		index[nic.CIDR] = len(out)
		out = append(out, nic)
	}
	for _, nic := range existing {
		add(nic)
	}
	for _, nic := range incoming {
		add(nic)
	}
	return out
}

func normalizeInternalNICs(in []InternalNIC) ([]InternalNIC, error) {
	out := make([]InternalNIC, 0, len(in))
	for _, nic := range in {
		normalized, err := normalizeInternalNIC(nic)
		if err != nil {
			return nil, err
		}
		out = mergeInternalNICs(out, []InternalNIC{normalized})
	}
	return out, nil
}

func scanTaskFoothold(sc interface{ Scan(...any) error }) (TaskFoothold, error) {
	var f TaskFoothold
	var nics []byte
	var fact sql.NullInt64
	if err := sc.Scan(&f.ID, &f.TaskID, &f.AssetID, &f.Kind, &f.Privilege, &nics,
		&f.PivotName, &f.State, &f.HealthNote, &fact, &f.CreatedAt, &f.UpdatedAt); err != nil {
		return TaskFoothold{}, err
	}
	if len(nics) > 0 {
		if err := json.Unmarshal(nics, &f.InternalNICs); err != nil {
			return TaskFoothold{}, fmt.Errorf("decode foothold %d internal nics: %w", f.ID, err)
		}
	}
	if fact.Valid {
		f.SourceFactID = &fact.Int64
	}
	return f, nil
}

// UpsertTaskFoothold creates or refreshes a foothold and merges verified
// internal networks, deduplicated by canonical CIDR.
func (d *DB) UpsertTaskFoothold(in TaskFoothold) (TaskFoothold, error) {
	if in.TaskID <= 0 || in.AssetID <= 0 {
		return TaskFoothold{}, errors.New("foothold requires task_id and asset_id")
	}
	if strings.TrimSpace(in.Kind) == "" {
		return TaskFoothold{}, errors.New("foothold requires kind")
	}
	nics, err := normalizeInternalNICs(in.InternalNICs)
	if err != nil {
		return TaskFoothold{}, err
	}
	encoded, err := json.Marshal(nics)
	if err != nil {
		return TaskFoothold{}, err
	}
	tx, err := d.Begin()
	if err != nil {
		return TaskFoothold{}, err
	}
	defer tx.Rollback() //nolint:errcheck

	var id int64
	var stored []byte
	err = tx.QueryRow(`SELECT id, internal_nics FROM task_footholds
WHERE task_id=$1 AND asset_id=$2 AND kind=$3 AND pivot_name=$4 FOR UPDATE`,
		in.TaskID, in.AssetID, in.Kind, in.PivotName).Scan(&id, &stored)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		out, err := scanTaskFoothold(tx.QueryRow(`INSERT INTO task_footholds(
 task_id, asset_id, kind, privilege, internal_nics, pivot_name, state, health_note, source_fact_id)
VALUES($1,$2,$3,COALESCE(NULLIF($4,''),'user'),$5,$6,COALESCE(NULLIF($7,''),'active'),$8,$9)
RETURNING `+taskFootholdCols,
			in.TaskID, in.AssetID, in.Kind, in.Privilege, string(encoded), in.PivotName,
			in.State, in.HealthNote, in.SourceFactID))
		if err != nil {
			return TaskFoothold{}, err
		}
		if err := tx.Commit(); err != nil {
			return TaskFoothold{}, err
		}
		return out, nil
	case err != nil:
		return TaskFoothold{}, err
	}

	var existing []InternalNIC
	if len(stored) > 0 {
		if err := json.Unmarshal(stored, &existing); err != nil {
			return TaskFoothold{}, fmt.Errorf("decode foothold %d internal nics: %w", id, err)
		}
	}
	merged, err := json.Marshal(mergeInternalNICs(existing, nics))
	if err != nil {
		return TaskFoothold{}, err
	}
	out, err := scanTaskFoothold(tx.QueryRow(`UPDATE task_footholds SET
 internal_nics=$2, privilege=COALESCE(NULLIF($3,''),privilege),
 source_fact_id=COALESCE($4,source_fact_id), updated_at=now()
WHERE id=$1 RETURNING `+taskFootholdCols,
		id, string(merged), in.Privilege, in.SourceFactID))
	if err != nil {
		return TaskFoothold{}, err
	}
	if err := tx.Commit(); err != nil {
		return TaskFoothold{}, err
	}
	return out, nil
}

// ListTaskFootholds returns every foothold owned by a task.
func (d *DB) ListTaskFootholds(taskID int64) ([]TaskFoothold, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := d.Query(`SELECT `+taskFootholdCols+` FROM task_footholds WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskFoothold
	for rows.Next() {
		f, err := scanTaskFoothold(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListActiveFootholdCIDRs returns the verified subnets of active footholds.
// An empty pivotName includes every active foothold of the task.
func (d *DB) ListActiveFootholdCIDRs(taskID int64, pivotName string) ([]*net.IPNet, error) {
	if taskID <= 0 {
		return nil, nil
	}
	query := `SELECT internal_nics FROM task_footholds WHERE task_id=$1 AND state='active'`
	args := []any{taskID}
	if pivotName != "" {
		query += ` AND pivot_name=$2`
		args = append(args, pivotName)
	}
	rows, err := d.Query(query+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*net.IPNet
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var nics []InternalNIC
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &nics); err != nil {
				return nil, err
			}
		}
		for _, nic := range nics {
			_, network, err := net.ParseCIDR(nic.CIDR)
			if err != nil {
				return nil, fmt.Errorf("foothold cidr %q: %w", nic.CIDR, err)
			}
			out = append(out, network)
		}
	}
	return out, rows.Err()
}

// UpdateTaskFootholdState records the lifecycle state and its health note.
func (d *DB) UpdateTaskFootholdState(taskID int64, pivotName, state, healthNote string) error {
	switch state {
	case "active", "degraded", "lost":
	default:
		return fmt.Errorf("foothold state %q must be active, degraded or lost", state)
	}
	res, err := d.Exec(`UPDATE task_footholds SET state=$3, health_note=$4, updated_at=now()
WHERE task_id=$1 AND pivot_name=$2`, taskID, pivotName, state, healthNote)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("foothold %q for task %d not found", pivotName, taskID)
	}
	return nil
}

// AppendFootholdProbedCIDR adds one probed subnet to every foothold sharing the
// pivot name. Re-appending the same CIDR leaves the stored list unchanged.
func (d *DB) AppendFootholdProbedCIDR(taskID int64, pivotName, cidrStr string) error {
	nic, err := normalizeInternalNIC(InternalNIC{CIDR: cidrStr, Source: "probed"})
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	rows, err := tx.Query(`SELECT id, internal_nics FROM task_footholds
WHERE task_id=$1 AND pivot_name=$2 FOR UPDATE`, taskID, pivotName)
	if err != nil {
		return err
	}
	type target struct {
		id  int64
		raw []byte
	}
	var targets []target
	for rows.Next() {
		var item target
		if err := rows.Scan(&item.id, &item.raw); err != nil {
			rows.Close()
			return err
		}
		targets = append(targets, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("foothold %q for task %d not found", pivotName, taskID)
	}
	for _, item := range targets {
		var existing []InternalNIC
		if len(item.raw) > 0 {
			if err := json.Unmarshal(item.raw, &existing); err != nil {
				return err
			}
		}
		merged, err := json.Marshal(mergeInternalNICs(existing, []InternalNIC{nic}))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE task_footholds SET internal_nics=$2, updated_at=now() WHERE id=$1`, item.id, string(merged)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
