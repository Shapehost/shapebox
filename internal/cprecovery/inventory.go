package cprecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

const maxRelations = 2048

// Inventory is a payload-free description of one schema: catalog definitions,
// per-table row counts with SHA-256 over sorted canonical row JSON, and
// sequence state. It is compared instead of dump bytes, whose OIDs and
// timestamps legitimately differ between dump and restore.
type Inventory struct {
	Catalog   json.RawMessage     `json:"catalog"`
	Tables    []TableDigest       `json:"tables"`
	Sequences []SequenceState     `json:"sequences"`
	Database  DatabaseDescription `json:"database"`
}
type TableDigest struct {
	Name   string `json:"name"`
	Rows   int64  `json:"rows"`
	SHA256 string `json:"sha256"`
}
type SequenceState struct {
	Name      string `json:"name"`
	LastValue int64  `json:"last_value"`
	IsCalled  bool   `json:"is_called"`
}
type DatabaseDescription struct {
	Encoding  string `json:"encoding"`
	Collation string `json:"collation"`
	Ctype     string `json:"ctype"`
}

// The catalog query is a parameterized port of the retained-schema backup
// inventory (scripts/lab/retained_schema_backup.py), extended with types.
const catalogSQL = `SELECT jsonb_build_object(
 'relations',(SELECT coalesce(jsonb_agg(x ORDER BY x.name),'[]') FROM (SELECT c.relname name,c.relkind kind,c.relpersistence persistence FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('r','p','S','v','m','f','i')) x),
 'columns',(SELECT coalesce(jsonb_agg(x ORDER BY x.relation,x.position),'[]') FROM (SELECT c.relname relation,a.attnum position,a.attname name,format_type(a.atttypid,a.atttypmod) type,a.attnotnull notnull,a.attidentity "identity",a.attgenerated generated,pg_get_expr(d.adbin,d.adrelid) default_expression FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum WHERE n.nspname=$1 AND c.relkind IN ('r','p','v') AND a.attnum>0 AND NOT a.attisdropped) x),
 'constraints',(SELECT coalesce(jsonb_agg(x ORDER BY x.relation,x.name),'[]') FROM (SELECT c.relname relation,k.conname name,pg_get_constraintdef(k.oid) definition FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1) x),
 'functions',(SELECT coalesce(jsonb_agg(x ORDER BY x.identity),'[]') FROM (SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')' identity,pg_get_functiondef(p.oid) definition FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=$1 AND p.prokind IN ('f','p')) x),
 'triggers',(SELECT coalesce(jsonb_agg(x ORDER BY x.relation,x.name),'[]') FROM (SELECT c.relname relation,t.tgname name,pg_get_triggerdef(t.oid) definition,t.tgenabled enabled FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND NOT t.tgisinternal) x),
 'sequences',(SELECT coalesce(jsonb_agg(x ORDER BY x.name),'[]') FROM (SELECT c.relname name,s.seqstart,s.seqincrement,s.seqmax,s.seqmin,s.seqcache,s.seqcycle FROM pg_sequence s JOIN pg_class c ON c.oid=s.seqrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1) x),
 'views',(SELECT coalesce(jsonb_agg(x ORDER BY x.name),'[]') FROM (SELECT c.relname name,pg_get_viewdef(c.oid,false) definition,ARRAY(SELECT option FROM unnest(c.reloptions) option ORDER BY option) options FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind='v') x),
 'indexes',(SELECT coalesce(jsonb_agg(x ORDER BY x.indexname),'[]') FROM (SELECT indexname,indexdef FROM pg_indexes WHERE schemaname=$1) x),
 'types',(SELECT coalesce(jsonb_agg(x ORDER BY x.name),'[]') FROM (SELECT t.typname name,t.typtype kind,format_type(t.typbasetype,t.typtypmod) base,(SELECT coalesce(jsonb_agg(e.enumlabel ORDER BY e.enumsortorder),'[]') FROM pg_enum e WHERE e.enumtypid=t.oid) labels FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname=$1 AND t.typtype IN ('e','d') ) x)
)::text`

// prepareInventory pins output formatting so row JSON is byte-stable across
// sessions. Callers own the transaction, which must be REPEATABLE READ.
func prepareInventory(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{"SET LOCAL search_path=pg_catalog", "SET LOCAL timezone='UTC'", "SET LOCAL datestyle='ISO, YMD'", "SET LOCAL intervalstyle='postgres'", "SET LOCAL extra_float_digits=3", "SET LOCAL bytea_output='hex'", "SET LOCAL statement_timeout='600s'"} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

func collectInventory(ctx context.Context, tx *sql.Tx, schema string) (Inventory, error) {
	var inv Inventory
	if err := prepareInventory(ctx, tx); err != nil {
		return inv, err
	}
	var supported bool
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*),coalesce(bool_and(c.relkind IN ('r','i','S','v')),true) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1`, schema).Scan(&count, &supported); err != nil {
		return inv, err
	}
	if count < 1 || count > maxRelations || !supported {
		return inv, errors.New("schema inventory is empty, too large or contains unsupported relation kinds")
	}
	if err := tx.QueryRowContext(ctx, `SELECT pg_encoding_to_char(encoding),datcollate,datctype FROM pg_database WHERE datname=current_database()`).Scan(&inv.Database.Encoding, &inv.Database.Collation, &inv.Database.Ctype); err != nil {
		return inv, err
	}
	var catalog string
	if err := tx.QueryRowContext(ctx, catalogSQL, schema).Scan(&catalog); err != nil {
		return inv, err
	}
	inv.Catalog = json.RawMessage(catalog)
	names, err := relationNames(ctx, tx, schema, "r")
	if err != nil {
		return inv, err
	}
	for _, name := range names {
		d, err := tableDigest(ctx, tx, schema, name)
		if err != nil {
			return inv, err
		}
		inv.Tables = append(inv.Tables, d)
	}
	if names, err = relationNames(ctx, tx, schema, "S"); err != nil {
		return inv, err
	}
	for _, name := range names {
		s := SequenceState{Name: name}
		if err = tx.QueryRowContext(ctx, `SELECT last_value,is_called FROM `+pgx.Identifier{schema, name}.Sanitize()).Scan(&s.LastValue, &s.IsCalled); err != nil {
			return inv, err
		}
		inv.Sequences = append(inv.Sequences, s)
	}
	return inv, nil
}

func relationNames(ctx context.Context, tx *sql.Tx, schema, kind string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind=$2 ORDER BY c.relname COLLATE "C"`, schema, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err = rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// tableDigest streams sorted canonical row JSON through SHA-256 in this
// process; no row payload is retained or written anywhere.
func tableDigest(ctx context.Context, tx *sql.Tx, schema, table string) (TableDigest, error) {
	d := TableDigest{Name: table}
	rows, err := tx.QueryContext(ctx, `SELECT j FROM (SELECT row_to_json(t)::text j FROM `+pgx.Identifier{schema, table}.Sanitize()+` t) r ORDER BY j COLLATE "C"`)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	h := sha256.New()
	var line []byte
	for rows.Next() {
		if err = rows.Scan(&line); err != nil {
			return d, err
		}
		if d.Rows > 0 {
			h.Write([]byte{'\n'})
		}
		h.Write(line)
		d.Rows++
	}
	if err = rows.Err(); err != nil {
		return d, err
	}
	d.SHA256 = hex.EncodeToString(h.Sum(nil))
	return d, nil
}

func (inv Inventory) canonical() ([]byte, error) {
	var catalog any
	// Preserve PostgreSQL bigint sequence parameters exactly. Decoding
	// through float64 can make adjacent limits above 2^53 look identical.
	if !json.Valid(inv.Catalog) {
		return nil, errors.New("invalid inventory catalog")
	}
	decoder := json.NewDecoder(bytes.NewReader(inv.Catalog))
	decoder.UseNumber()
	if err := decoder.Decode(&catalog); err != nil {
		return nil, err
	}
	copy := inv
	raw, err := json.Marshal(catalog)
	if err != nil {
		return nil, err
	}
	copy.Catalog = raw
	return json.Marshal(copy)
}

// compareInventory reports only which section differs, never values.
func compareInventory(want, got Inventory) error {
	a, err := want.canonical()
	if err != nil {
		return err
	}
	b, err := got.canonical()
	if err != nil {
		return err
	}
	if string(a) == string(b) {
		return nil
	}
	switch {
	case want.Database != got.Database:
		return errors.New("database encoding or collation differs")
	case len(want.Tables) != len(got.Tables):
		return errors.New("table set differs")
	}
	for i := range want.Tables {
		if want.Tables[i] != got.Tables[i] {
			return fmt.Errorf("table %q differs", want.Tables[i].Name)
		}
	}
	if len(want.Sequences) != len(got.Sequences) {
		return errors.New("sequence set differs")
	}
	for i := range want.Sequences {
		if want.Sequences[i] != got.Sequences[i] {
			return fmt.Errorf("sequence %q differs", want.Sequences[i].Name)
		}
	}
	return errors.New("catalog definitions differ")
}
