package intel

import (
	"context"
	"database/sql"
)

// DB 是 intel 包需要的最小存储面，形状与 database/sql 一致：
// 4zreco 的 *db.DB（内嵌 *sql.DB）直接满足本接口，无需适配器；
// 测试与其他宿主可用任何 *sql.DB 实现。SQL 是 PostgreSQL 方言
// （text[]、::timestamptz、JSONB、ILIKE）——驱动需为 pgx/stdlib 或等价 PG 驱动。
type DB interface {
	ExecContext(ctx context.Context, sql string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, sql string, args ...any) (Rows, error)
	QueryRowContext(ctx context.Context, sql string, args ...any) Row
}

// Rows 是查询游标（*sql.Rows 的最小子集）。
type Rows interface {
	Close() error
	Next() bool
	Scan(dest ...any) error
	Err() error
}

// Row 是单行结果（*sql.Row 的最小子集）。
type Row interface {
	Scan(dest ...any) error
}
