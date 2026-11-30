package db

// ActivitiesByIDs loads execution steps by id, limited to the current
// exploration and its direct source tasks. Anything else returns no row, which
// keeps a proof check from reading another task's trace by guessing ids.
func (s *ExplorationStore) ActivitiesByIDs(ids []int64) ([]Activity, error) {
	if s == nil || len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT a.id, COALESCE(a.worker,''), COALESCE(a.kind,''),
       COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error,
       COALESCE(a.summary,''), COALESCE(a.detail,''), a.metadata, a.created_at
FROM activity a
WHERE a.id = ANY($1)
  AND (
    a.exploration_id = $2
    OR a.exploration_id IN (
      SELECT source.exploration_id
      FROM tasks owner
      JOIN task_relations relation ON relation.task_id = owner.id
      JOIN tasks source ON source.id = relation.source_task_id AND source.deleted_at IS NULL
      WHERE owner.exploration_id = $2 AND owner.deleted_at IS NULL
    )
  )
ORDER BY a.id`, ids, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Activity, 0, len(ids))
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID,
			&a.IsError, &a.Summary, &a.Detail, &a.Metadata, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
