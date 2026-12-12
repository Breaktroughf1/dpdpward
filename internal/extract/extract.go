// Package extract finds data stores and their fields in source trees without
// executing or importing anything: SQL DDL, Prisma, Django, SQLAlchemy,
// Peewee, TypeORM, Mongoose, Rails schema.rb, JPA/Hibernate entities and Go
// structs with persistence tags. Parsers are deliberately tolerant line
// scanners; a file they do not understand yields nothing rather than an error.
package extract

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Breaktroughf1/dpdpward/internal/model"
)

// Result is everything found under a root.
type Result struct {
	Stores  []model.Store `json:"stores"`
	Files   int           `json:"files_scanned"`
	Skipped []string      `json:"skipped,omitempty"`
}

// MaxFileSize bounds the files read (bytes).
const MaxFileSize = 2 << 20

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
	".venv": true, "venv": true, "__pycache__": true, "target": true, ".terraform": true, ".next": true}

// Walk extracts stores from every recognised file under root. Paths in the
// result are relative to root and use forward slashes.
func Walk(root string, exclude []string) (Result, error) {
	var res Result
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			res.Skipped = append(res.Skipped, p+": "+err.Error())
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || excluded(rel, exclude)) {
				return filepath.SkipDir
			}
			return nil
		}
		if excluded(rel, exclude) || !d.Type().IsRegular() {
			return nil
		}
		parse := parserFor(rel)
		if parse == nil {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > MaxFileSize {
			res.Skipped = append(res.Skipped, rel+": too large or unreadable")
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			res.Skipped = append(res.Skipped, rel+": "+err.Error())
			return nil
		}
		res.Files++
		for _, s := range parse(data) {
			s.File = rel
			res.Stores = append(res.Stores, s)
		}
		return nil
	})
	sort.SliceStable(res.Stores, func(i, j int) bool {
		if res.Stores[i].File != res.Stores[j].File {
			return res.Stores[i].File < res.Stores[j].File
		}
		return res.Stores[i].Line < res.Stores[j].Line
	})
	return res, err
}

func excluded(rel string, patterns []string) bool {
	for _, p := range patterns {
		if ok, _ := filepath.Match(p, rel); ok {
			return true
		}
		if strings.HasSuffix(p, "/**") && strings.HasPrefix(rel+"/", strings.TrimSuffix(p, "**")) {
			return true
		}
	}
	return false
}

type parser func([]byte) []model.Store

func parserFor(rel string) parser {
	base := strings.ToLower(filepath.Base(rel))
	ext := strings.ToLower(filepath.Ext(rel))
	switch {
	case ext == ".sql":
		return SQL
	case ext == ".prisma":
		return Prisma
	case base == "schema.rb" || (ext == ".rb" && strings.Contains(rel, "db/migrate/")):
		return Rails
	case ext == ".py":
		return func(b []byte) []model.Store { return append(Python(b), Peewee(b)...) }
	case ext == ".ts" || ext == ".js" || ext == ".mjs" || ext == ".cjs":
		return JS
	case ext == ".php":
		return Laravel
	case ext == ".cs":
		return func(b []byte) []model.Store { return efcore(b, rel) }
	case ext == ".java" || ext == ".kt":
		return JPA
	case ext == ".go":
		return Go
	}
	return nil
}

// lines returns the file split into lines (without terminators).
func lines(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), MaxFileSize)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

func unquote(s string) string {
	return strings.Trim(s, "`\"'[] ")
}

// ---------------------------------------------------------------- SQL DDL

var (
	createTableRe = regexp.MustCompile(`(?i)^\s*create\s+(?:temporary\s+|temp\s+|unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?([` + "`" + `"\[\]\w.]+)\s*\(?`)
	sqlColRe      = regexp.MustCompile(`^\s*([` + "`" + `"\[]?[A-Za-z_][\w]*[` + "`" + `"\]]?)\s+([A-Za-z][\w]*(?:\s*\([^)]*\))?)`)
	sqlNotColRe   = regexp.MustCompile(`(?i)^\s*(constraint|primary|foreign|unique|key|index|check|exclude|fulltext|spatial|period|like)\b`)
	alterAddRe    = regexp.MustCompile(`(?i)^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([` + "`" + `"\[\]\w.]+)\s+add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?([` + "`" + `"\[]?[A-Za-z_]\w*[` + "`" + `"\]]?)\s+([A-Za-z]\w*)`)
)

// SQL parses CREATE TABLE and ALTER TABLE ... ADD COLUMN statements.
func SQL(data []byte) []model.Store {
	ls := lines(data)
	var out []model.Store
	idx := map[string]int{}
	for i := 0; i < len(ls); i++ {
		if m := alterAddRe.FindStringSubmatch(ls[i]); m != nil {
			name := tableName(m[1])
			k, ok := idx[strings.ToLower(name)]
			if !ok {
				out = append(out, model.Store{Name: name, Kind: "sql-table", Line: i + 1})
				k = len(out) - 1
				idx[strings.ToLower(name)] = k
			}
			out[k].Fields = append(out[k].Fields, model.Field{Name: unquote(m[2]), Type: strings.ToLower(m[3]), Line: i + 1})
			continue
		}
		m := createTableRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		st := model.Store{Name: tableName(m[1]), Kind: "sql-table", Line: i + 1}
		depth := strings.Count(ls[i], "(") - strings.Count(ls[i], ")")
		// Columns declared on the same line after "(".
		rest := ""
		if j := strings.Index(ls[i], "("); j >= 0 {
			rest = ls[i][j+1:]
		}
		body := []struct {
			text string
			line int
		}{{rest, i + 1}}
		for j := i + 1; j < len(ls) && depth > 0; j++ {
			body = append(body, struct {
				text string
				line int
			}{ls[j], j + 1})
			depth += strings.Count(ls[j], "(") - strings.Count(ls[j], ")")
			i = j
		}
		for _, b := range body {
			for _, part := range strings.Split(b.text, ",") {
				part = strings.TrimSpace(strings.SplitN(part, "--", 2)[0])
				if part == "" || sqlNotColRe.MatchString(part) {
					continue
				}
				cm := sqlColRe.FindStringSubmatch(part)
				if cm == nil {
					continue
				}
				typ := strings.ToLower(strings.Fields(cm[2])[0])
				if typ == "as" || typ == "select" {
					continue
				}
				st.Fields = append(st.Fields, model.Field{Name: unquote(cm[1]), Type: typ, Line: b.line})
			}
		}
		if len(st.Fields) > 0 {
			if k, ok := idx[strings.ToLower(st.Name)]; ok {
				out[k].Fields = append(out[k].Fields, st.Fields...)
			} else {
				idx[strings.ToLower(st.Name)] = len(out)
				out = append(out, st)
			}
		}
	}
	return out
}

func tableName(s string) string {
	s = unquote(s)
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		s = unquote(s[i+1:])
	}
	return s
}

// ----------------------------------------------------------------- Prisma

var (
	prismaModelRe = regexp.MustCompile(`^\s*model\s+(\w+)\s*\{`)
	prismaFieldRe = regexp.MustCompile(`^\s*(\w+)\s+([A-Za-z]\w*)(\[\])?\??`)
	prismaMapRe   = regexp.MustCompile(`@@map\(\s*"([^"]+)"`)
)

// Prisma parses `model X { ... }` blocks.
func Prisma(data []byte) []model.Store {
	ls := lines(data)
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		m := prismaModelRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		st := model.Store{Name: m[1], Kind: "prisma-model", Line: i + 1}
		for j := i + 1; j < len(ls); j++ {
			l := strings.TrimSpace(ls[j])
			if strings.HasPrefix(l, "}") {
				i = j
				break
			}
			if mm := prismaMapRe.FindStringSubmatch(l); mm != nil {
				st.Name = mm[1]
				continue
			}
			if strings.HasPrefix(l, "//") || strings.HasPrefix(l, "@@") {
				continue
			}
			if fm := prismaFieldRe.FindStringSubmatch(l); fm != nil {
				st.Fields = append(st.Fields, model.Field{Name: fm[1], Type: fm[2], Line: j + 1})
			}
		}
		out = append(out, st)
	}
	return out
}

// ------------------------------------------------- Python: Django, SQLAlchemy

var (
	pyClassRe      = regexp.MustCompile(`^class\s+(\w+)\s*\(([^)]*)\)\s*:`)
	djangoFieldRe  = regexp.MustCompile(`^\s+(\w+)\s*=\s*(?:models\.)?(\w+Field|ForeignKey|OneToOneField|ManyToManyField)\s*\(`)
	saColumnRe     = regexp.MustCompile(`^\s+(\w+)\s*(?::\s*[^=]+)?=\s*(?:sa\.|db\.|sqlalchemy\.)?(?:Column|mapped_column)\s*\(\s*(?:(?:sa\.|db\.)?(\w+))?`)
	saTablenameRe  = regexp.MustCompile(`^\s+__tablename__\s*=\s*["']([^"']+)["']`)
	djangoDbTable  = regexp.MustCompile(`^\s+db_table\s*=\s*["']([^"']+)["']`)
	pydanticRe     = regexp.MustCompile(`^\s+(\w+)\s*:\s*([\w\[\]., |]+?)\s*(?:=|$)`)
	persistedBases = regexp.MustCompile(`(models\.Model|Model|Base|DeclarativeBase|db\.Model|SQLModel|Document)`)
)

// Python parses Django models, SQLAlchemy declarative models and SQLModel
// tables (classes whose bases look persisted).
func Python(data []byte) []model.Store {
	ls := lines(data)
	peeweeClasses := peeweeClassLines(ls)
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		m := pyClassRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		if peeweeClasses[i] {
			continue // Peewee models are handled by the Peewee extractor
		}
		if !persistedBases.MatchString(m[2]) {
			continue
		}
		sqlModel := strings.Contains(m[2], "SQLModel")
		if sqlModel && !strings.Contains(m[2], "table=True") {
			continue
		}
		kind := "django-model"
		if !strings.Contains(m[2], "models.Model") {
			kind = "sqlalchemy-model"
		}
		st := model.Store{Name: m[1], Kind: kind, Line: i + 1}
		for j := i + 1; j < len(ls); j++ {
			l := ls[j]
			if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
				i = j - 1
				break
			}
			if tm := saTablenameRe.FindStringSubmatch(l); tm != nil {
				st.Name = tm[1]
				continue
			}
			if tm := djangoDbTable.FindStringSubmatch(l); tm != nil {
				st.Name = tm[1]
				continue
			}
			if fm := djangoFieldRe.FindStringSubmatch(l); fm != nil {
				st.Fields = append(st.Fields, model.Field{Name: fm[1], Type: fm[2], Line: j + 1})
				continue
			}
			if fm := saColumnRe.FindStringSubmatch(l); fm != nil {
				st.Fields = append(st.Fields, model.Field{Name: fm[1], Type: fm[2], Line: j + 1})
				continue
			}
			if sqlModel {
				if fm := pydanticRe.FindStringSubmatch(l); fm != nil && !strings.HasPrefix(fm[1], "_") && fm[1] != "model_config" {
					st.Fields = append(st.Fields, model.Field{Name: fm[1], Type: strings.TrimSpace(fm[2]), Line: j + 1})
				}
			}
			if j == len(ls)-1 {
				i = j
			}
		}
		if len(st.Fields) > 0 {
			out = append(out, st)
		}
	}
	return out
}

// ------------------------------------------------- Python: Peewee

var (
	peeweeClassRe          = regexp.MustCompile(`^class\s+(\w+)\s*\(([^)]*)\s*\)\s*:`)
	peeweeFieldRe          = regexp.MustCompile(`^\s+(\w+)\s*=\s*(?:peewee\.)?(\w+)Field\s*\(`)
	peeweeQualifiedFieldRe = regexp.MustCompile(`^\s+\w+\s*=\s*peewee\.\w+Field\s*\(`)
	djangoQualifiedFieldRe = regexp.MustCompile(`^\s+\w+\s*=\s*models\.(\w+Field|ForeignKey|OneToOneField|ManyToManyField)\s*\(`)
	peeweeModelImportRe    = regexp.MustCompile(`^from\s+peewee\b.*\bimport\b.*(?:\bModel\b|\*)`)
	otherModelImportRe     = regexp.MustCompile(`^from\s+(?:django|sqlalchemy|flask_sqlalchemy|sqlmodel)\b.*\bimport\b.*(?:\bModel\b|\*)`)
	peeweeTableRe          = regexp.MustCompile(`^\s+(?:db_table|table_name)\s*=\s*["']([^"']+)["']`)
	peeweeMetaRe           = regexp.MustCompile(`^\s*class\s+Meta\b`)
	pyCommentRe            = regexp.MustCompile(`^\s*#`)
	pyScopeRe              = regexp.MustCompile(`^\s*(?:(?:async\s+)?def|class)\s+\w+`)
)

// isPythonComment reports whether a line holds only a comment, which carries
// no indentation meaning for the class body.
func isPythonComment(l string) bool { return pyCommentRe.MatchString(l) }

// indentWidth returns the visual width of a line's leading whitespace so
// nested blocks (methods, Meta) can be told apart from the class body.
func indentWidth(l string) int {
	n := 0
	for _, r := range l {
		switch r {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

// pythonCodePart returns s up to the first comment marker outside any
// string literal, so brackets and line continuations inside comments do
// not affect header tracking.
func pythonCodePart(s string) string {
	rs := []rune(s)
	var quote rune
	quoteLen := 0
	escaped := false
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if quote != 0 {
			if quoteLen == 3 {
				if r == quote && i+2 < len(rs) && rs[i+1] == quote && rs[i+2] == quote {
					quote, quoteLen = 0, 0
					i += 2
				}
				continue
			}
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote, quoteLen = 0, 0
			}
			continue
		}
		switch r {
		case '#':
			return string(rs[:i])
		case '\'', '"':
			if i+2 < len(rs) && rs[i+1] == r && rs[i+2] == r {
				quote, quoteLen = r, 3
				i += 2
			} else {
				quote, quoteLen = r, 1
			}
		}
	}
	return s
}

// bracketDelta is the net opening-bracket count of a Python line outside
// strings and comments. A def/class header with a positive delta (or a
// trailing backslash) continues on the next line, possibly at an
// indentation that would otherwise look like a dedent out of the scope.
func bracketDelta(s string) int {
	rs := []rune(pythonCodePart(s))
	depth := 0
	var quote rune
	quoteLen := 0
	escaped := false
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if quote != 0 {
			if quoteLen == 3 {
				if r == quote && i+2 < len(rs) && rs[i+1] == quote && rs[i+2] == quote {
					quote, quoteLen = 0, 0
					i += 2
				}
				continue
			}
			if escaped {
				escaped = false
				continue
			}
			if r == '\\' {
				escaped = true
				continue
			}
			if r == quote {
				quote, quoteLen = 0, 0
			}
			continue
		}
		switch r {
		case '\'', '"':
			if i+2 < len(rs) && rs[i+1] == r && rs[i+2] == r {
				quote, quoteLen = r, 3
				i += 2
			} else {
				quote, quoteLen = r, 1
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
	}
	return depth
}

// hasLineContinuation reports whether the code part of a line ends with a
// backslash line continuation.
func hasLineContinuation(s string) bool {
	return strings.HasSuffix(strings.TrimSpace(pythonCodePart(s)), `\`)
}

// peeweeClassLines returns the line indexes of class declarations that the
// Peewee extractor owns. A bare `Model` base is ambiguous (Peewee, Django and
// SQLAlchemy can all be imported that way), so ownership is decided from the
// class body and imports: `peewee.Model` and subclasses of a local Peewee
// base (e.g. a shared `BaseModel`) are always Peewee, a bare `Model` with
// Peewee fields is Peewee, and a bare `Model` with `Column(...)` or
// `models.*Field(...)` fields stays with the Django/SQLAlchemy extractor so
// its inventory is preserved instead of vanishing.
func peeweeClassLines(ls []string) map[int]bool {
	out := map[int]bool{}
	known := map[string]bool{}
	peeweeImport, otherImport := modelImports(ls)
	for i, l := range ls {
		m := pyClassRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if isPeeweeClass(m[2], ls, i, known, peeweeImport, otherImport) {
			out[i] = true
			known[m[1]] = true
		}
	}
	return out
}

func modelImports(ls []string) (peewee, other bool) {
	for _, l := range ls {
		if peeweeModelImportRe.MatchString(l) {
			peewee = true
		}
		if otherModelImportRe.MatchString(l) {
			other = true
		}
	}
	return peewee, other
}

func isPeeweeClass(bases string, ls []string, start int, known map[string]bool, peeweeImport, otherImport bool) bool {
	var tokens []string
	for _, t := range strings.Split(bases, ",") {
		if t = strings.TrimSpace(t); t != "" {
			tokens = append(tokens, t)
		}
	}
	for _, t := range tokens {
		if t == "peewee.Model" || strings.Contains(t, "peewee.Model") || known[t] {
			return true
		}
	}
	for _, t := range tokens {
		switch t {
		case "models.Model", "db.Model", "SQLModel", "Document", "DeclarativeBase", "Base":
			return false
		}
		if strings.Contains(t, "SQLModel") {
			return false
		}
	}
	hasPeewee, hasQualifiedPeewee, hasOther := classBodyFields(ls, start)
	for _, t := range tokens {
		if t == "Model" {
			if hasOther {
				return false
			}
			if hasQualifiedPeewee {
				return true
			}
			if peeweeImport && !otherImport {
				return true
			}
			if otherImport && !peeweeImport {
				return false
			}
			return hasPeewee
		}
	}
	// Subclass of a base defined elsewhere (or a fieldless bare-Model base
	// that could not be classified above): qualified peewee fields are
	// unambiguous evidence of Peewee ownership.
	return hasQualifiedPeewee && !hasOther
}

func classBodyFields(ls []string, start int) (peewee, qualifiedPeewee, other bool) {
	for j := range classScope(ls, start) {
		l := ls[j]
		if peeweeFieldRe.MatchString(l) {
			peewee = true
		}
		if peeweeQualifiedFieldRe.MatchString(l) {
			qualifiedPeewee = true
		}
		if saColumnRe.MatchString(l) || djangoQualifiedFieldRe.MatchString(l) {
			other = true
		}
	}
	return peewee, qualifiedPeewee, other
}

// classScope returns the line indexes that bind names in the class scope of
// the Python class starting at line start: the class body and blocks nested
// in it (if/try/for/with), but not methods, nested classes or Meta bodies,
// whose assignments are locals rather than model fields.
func classScope(ls []string, start int) map[int]bool {
	scope, _, _ := classScopeInfo(ls, start)
	return scope
}

// classScopeInfo is classScope plus the table overrides declared directly
// in a class-scope Meta body (keyed by line) and the first line after the
// class body. Meta is recognised at the same class-scope positions as
// fields, including inside class-level if/try/for/with blocks, but not
// inside methods or unrelated nested classes. A multiline def/class
// header (unclosed brackets or a trailing backslash) is tracked as a
// continuation before any dedent is treated as ending a local scope, so
// the closing `):` line cannot leak the following method body into the
// class scope, while fields after the method are still collected.
func classScopeInfo(ls []string, start int) (scope map[int]bool, metaTables map[int]string, end int) {
	scope = map[int]bool{}
	metaTables = map[int]string{}
	metaIndent := -1
	metaBodyIndent := -1
	localIndent := -1
	inHeader := false
	headerDepth := 0
	startHeader := func(l string) {
		if !pyScopeRe.MatchString(l) {
			return
		}
		if d := bracketDelta(l); d > 0 {
			inHeader, headerDepth = true, d
		} else if hasLineContinuation(l) {
			inHeader, headerDepth = true, d
		}
	}
	end = len(ls)
	for j := start + 1; j < len(ls); j++ {
		l := ls[j]
		if strings.TrimSpace(l) == "" || isPythonComment(l) {
			continue
		}
		if inHeader {
			headerDepth += bracketDelta(l)
			if headerDepth <= 0 && !hasLineContinuation(l) {
				inHeader, headerDepth = false, 0
			}
			continue
		}
		ind := indentWidth(l)
		if ind == 0 {
			end = j
			break
		}
		if metaIndent >= 0 {
			if ind <= metaIndent {
				metaIndent, metaBodyIndent = -1, -1 // dedented out of Meta
			} else {
				if metaBodyIndent < 0 {
					metaBodyIndent = ind
				}
				if ind == metaBodyIndent {
					if tm := peeweeTableRe.FindStringSubmatch(l); tm != nil {
						metaTables[j] = tm[1]
					}
				}
				startHeader(l)
				continue
			}
		}
		if localIndent >= 0 {
			if ind <= localIndent {
				localIndent = -1 // dedented back to the enclosing class-scope block
			} else {
				startHeader(l)
				continue
			}
		}
		if peeweeMetaRe.MatchString(l) {
			metaIndent, metaBodyIndent = ind, -1
			startHeader(l)
			continue
		}
		if pyScopeRe.MatchString(l) {
			localIndent = ind
			startHeader(l)
			continue
		}
		scope[j] = true
	}
	return scope, metaTables, end
}

// Peewee parses Peewee ORM models: classes subclassing `peewee.Model`, a
// bare `Model` imported from Peewee, or a local Peewee base class, with
// fields declared as peewee field instances and an optional
// `Meta.table_name` (or legacy `Meta.db_table`) for the table name.
func Peewee(data []byte) []model.Store {
	ls := lines(data)
	peeweeClasses := peeweeClassLines(ls)
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		m := peeweeClassRe.FindStringSubmatch(ls[i])
		if m == nil || !peeweeClasses[i] {
			continue
		}
		st := model.Store{Name: m[1], Kind: "peewee-model", Line: i + 1}
		scope, metaTables, end := classScopeInfo(ls, i)
		for j := i + 1; j < end; j++ {
			if name, ok := metaTables[j]; ok {
				st.Name = name
			}
			if scope[j] {
				if fm := peeweeFieldRe.FindStringSubmatch(ls[j]); fm != nil {
					st.Fields = append(st.Fields, model.Field{Name: fm[1], Type: fm[2], Line: j + 1})
				}
			}
		}
		i = end - 1
		if st.Name != m[1] {
			st.Model = m[1]
		}
		if len(st.Fields) > 0 {
			out = append(out, st)
		}
	}
	return out
}

// ----------------------------------------------- JS/TS: TypeORM, Mongoose

var (
	typeormEntityRe = regexp.MustCompile(`@Entity\(\s*(?:["']([^"']+)["']|\{[^}]*name\s*:\s*["']([^"']+)["'])?`)
	tsClassRe       = regexp.MustCompile(`class\s+(\w+)`)
	typeormColRe    = regexp.MustCompile(`@(?:Column|PrimaryGeneratedColumn|PrimaryColumn|CreateDateColumn|UpdateDateColumn)\b`)
	tsPropRe        = regexp.MustCompile(`^\s*(?:public\s+|private\s+|protected\s+|readonly\s+)*(\w+)\s*[!?]?\s*:\s*([\w\[\]<> |]+)`)
	mongooseRe      = regexp.MustCompile(`(?:new\s+(?:mongoose\.)?Schema|mongoose\.Schema)\s*(?:<[^>]*>)?\s*\(\s*\{`)
	mongooseModelRe = regexp.MustCompile(`model\s*(?:<[^>]*>)?\s*\(\s*["'](\w+)["']`)
	jsKeyRe         = regexp.MustCompile(`^\s*["']?(\w+)["']?\s*:\s*(\{|\[|[A-Za-z]\w*)`)
	constNameRe     = regexp.MustCompile(`(?:const|let|var)\s+(\w+)\s*=`)
)

// JS parses TypeORM entities, Mongoose schemas, Sequelize models and
// migrations, and Drizzle tables.
func JS(data []byte) []model.Store {
	ls := lines(data)
	out := append(sequelize(ls), drizzle(ls)...)
	for i := 0; i < len(ls); i++ {
		if m := typeormEntityRe.FindStringSubmatch(ls[i]); m != nil {
			name := m[1] + m[2]
			st := model.Store{Kind: "typeorm-entity", Line: i + 1}
			depth := 0
			started := false
			pendingCol := false
			for j := i; j < len(ls); j++ {
				if st.Name == "" && name == "" {
					if cm := tsClassRe.FindStringSubmatch(ls[j]); cm != nil {
						st.Name = cm[1]
					}
				}
				if typeormColRe.MatchString(ls[j]) {
					pendingCol = true
				}
				if pendingCol && j > i {
					if pm := tsPropRe.FindStringSubmatch(ls[j]); pm != nil && !strings.Contains(ls[j], "@") {
						st.Fields = append(st.Fields, model.Field{Name: pm[1], Type: strings.TrimSpace(pm[2]), Line: j + 1})
						pendingCol = false
					}
				}
				depth += strings.Count(ls[j], "{") - strings.Count(ls[j], "}")
				if strings.Contains(ls[j], "{") {
					started = true
				}
				if started && depth <= 0 {
					i = j
					break
				}
			}
			if name != "" {
				st.Name = name
			}
			if len(st.Fields) > 0 {
				out = append(out, st)
			}
			continue
		}
		if mongooseRe.MatchString(ls[i]) {
			st := model.Store{Kind: "mongoose-schema", Line: i + 1}
			if cm := constNameRe.FindStringSubmatch(ls[i]); cm != nil {
				st.Name = strings.TrimSuffix(strings.TrimSuffix(cm[1], "Schema"), "schema")
			}
			depth := strings.Count(ls[i], "{") - strings.Count(ls[i], "}")
			for j := i + 1; j < len(ls) && depth > 0; j++ {
				if depth == 1 {
					if km := jsKeyRe.FindStringSubmatch(ls[j]); km != nil {
						st.Fields = append(st.Fields, model.Field{Name: km[1], Type: km[2], Line: j + 1})
					}
				}
				depth += strings.Count(ls[j], "{") - strings.Count(ls[j], "}")
				i = j
			}
			// Prefer the collection name from mongoose.model("Name", schema).
			for _, l := range ls {
				if mm := mongooseModelRe.FindStringSubmatch(l); mm != nil && strings.EqualFold(mm[1], st.Name) {
					st.Name = mm[1]
				}
			}
			if st.Name == "" {
				st.Name = "schema"
			}
			if len(st.Fields) > 0 {
				out = append(out, st)
			}
		}
	}
	return out
}

// ------------------------------------------------------------- Rails

var (
	railsTableRe = regexp.MustCompile(`create_table\s+[:"']?(\w+)["']?`)
	railsColRe   = regexp.MustCompile(`^\s*t\.(\w+)\s+[:"'](\w+)["']?`)
	railsAddRe   = regexp.MustCompile(`add_column\s+[:"'](\w+)["']?\s*,\s*[:"'](\w+)["']?\s*,\s*:(\w+)`)
)

// Rails parses db/schema.rb and migrations.
func Rails(data []byte) []model.Store {
	ls := lines(data)
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		if m := railsAddRe.FindStringSubmatch(ls[i]); m != nil {
			out = append(out, model.Store{Name: m[1], Kind: "rails-table", Line: i + 1,
				Fields: []model.Field{{Name: m[2], Type: m[3], Line: i + 1}}})
			continue
		}
		m := railsTableRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		st := model.Store{Name: m[1], Kind: "rails-table", Line: i + 1}
		for j := i + 1; j < len(ls); j++ {
			if strings.TrimSpace(ls[j]) == "end" {
				i = j
				break
			}
			if cm := railsColRe.FindStringSubmatch(ls[j]); cm != nil && cm[1] != "index" && cm[1] != "timestamps" {
				st.Fields = append(st.Fields, model.Field{Name: cm[2], Type: cm[1], Line: j + 1})
			}
		}
		out = append(out, st)
	}
	return out
}

// --------------------------------------------------------- Java/Kotlin JPA

var (
	jpaEntityRe = regexp.MustCompile(`@(?:Entity|Document|Table)\b`)
	jpaTableRe  = regexp.MustCompile(`@Table\s*\(\s*(?:name\s*=\s*)?"([^"]+)"`)
	jpaClassRe  = regexp.MustCompile(`(?:class|record)\s+(\w+)`)
	javaFieldRe = regexp.MustCompile(`^\s*(?:private|protected|public)?\s*(?:final\s+)?([A-Z][\w<>,\s]*?)\s+(\w+)\s*(?:=[^;]*)?;`)
	ktFieldRe   = regexp.MustCompile(`^\s*(?:val|var)\s+(\w+)\s*:\s*([\w<>?, ]+)`)
)

// JPA parses JPA/Hibernate (and Spring Data) entities in Java or Kotlin.
func JPA(data []byte) []model.Store {
	ls := lines(data)
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		if !jpaEntityRe.MatchString(ls[i]) {
			continue
		}
		st := model.Store{Kind: "jpa-entity", Line: i + 1}
		table := ""
		depth := 0
		started := false
		for j := i; j < len(ls); j++ {
			if tm := jpaTableRe.FindStringSubmatch(ls[j]); tm != nil {
				table = tm[1]
			}
			if st.Name == "" {
				if cm := jpaClassRe.FindStringSubmatch(ls[j]); cm != nil {
					st.Name = cm[1]
				}
			}
			if started && depth == 1 && !strings.Contains(ls[j], "(") {
				if fm := javaFieldRe.FindStringSubmatch(ls[j]); fm != nil && !strings.Contains(ls[j], " static ") {
					st.Fields = append(st.Fields, model.Field{Name: fm[2], Type: strings.TrimSpace(fm[1]), Line: j + 1})
				} else if km := ktFieldRe.FindStringSubmatch(ls[j]); km != nil {
					st.Fields = append(st.Fields, model.Field{Name: km[1], Type: strings.TrimSpace(km[2]), Line: j + 1})
				}
			}
			// Kotlin data-class constructor parameters: `val x: T,`
			if st.Name != "" && !started {
				if km := ktFieldRe.FindStringSubmatch(ls[j]); km != nil {
					st.Fields = append(st.Fields, model.Field{Name: km[1], Type: strings.TrimSpace(km[2]), Line: j + 1})
				}
			}
			depth += strings.Count(ls[j], "{") - strings.Count(ls[j], "}")
			if strings.Contains(ls[j], "{") {
				started = true
			}
			if started && depth <= 0 {
				i = j
				break
			}
		}
		if table != "" {
			st.Name = table
		}
		if len(st.Fields) > 0 {
			out = append(out, st)
		}
	}
	return out
}

// ------------------------------------------------------------------- Go

var (
	goStructRe = regexp.MustCompile(`^type\s+(\w+)\s+struct\s*\{`)
	goFieldRe  = regexp.MustCompile("^\\s+(\\w+)\\s+([\\w.*\\[\\]]+)\\s*(`[^`]*`)?")
	goTagRe    = regexp.MustCompile(`(db|gorm|bson|dynamodbav|firestore|pg|sql)\s*:\s*"([^"]*)"`)
	gormColRe  = regexp.MustCompile(`column:(\w+)`)
	goTableRe  = regexp.MustCompile(`func\s*\(\s*(?:\w+\s+)?\*?(\w+)\s*\)\s*TableName\s*\(\s*\)\s*string\s*\{\s*return\s*"([^"]+)"`)
)

// Go parses structs whose fields carry persistence tags (db, gorm, bson, ...).
func Go(data []byte) []model.Store {
	ls := lines(data)
	tables := map[string]string{}
	for _, m := range goTableRe.FindAllStringSubmatch(string(data), -1) {
		tables[m[1]] = m[2]
	}
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		m := goStructRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		st := model.Store{Name: m[1], Kind: "go-struct", Line: i + 1}
		if t, ok := tables[m[1]]; ok {
			st.Name = t
		}
		tagged := false
		for j := i + 1; j < len(ls); j++ {
			if strings.HasPrefix(strings.TrimSpace(ls[j]), "}") {
				i = j
				break
			}
			fm := goFieldRe.FindStringSubmatch(ls[j])
			if fm == nil {
				continue
			}
			name := fm[1]
			if tm := goTagRe.FindStringSubmatch(fm[3]); tm != nil {
				tagged = true
				col := strings.Split(tm[2], ",")[0]
				if tm[1] == "gorm" {
					col = ""
					if cm := gormColRe.FindStringSubmatch(tm[2]); cm != nil {
						col = cm[1]
					}
					if tm[2] == "-" {
						continue
					}
				}
				if col == "-" {
					continue
				}
				if col != "" {
					name = col
				}
			}
			st.Fields = append(st.Fields, model.Field{Name: name, Type: fm[2], Line: j + 1})
		}
		if tagged && len(st.Fields) > 0 {
			out = append(out, st)
		}
	}
	return out
}

// ------------------------------------------------- Sequelize and Drizzle

var (
	seqDefineRe  = regexp.MustCompile(`\.define\(\s*["'](\w+)["']\s*,\s*\{`)
	seqInitRe    = regexp.MustCompile(`^\s*(\w+)\.init\(\s*\{`)
	seqCreateRe  = regexp.MustCompile(`createTable\(\s*["'](\w+)["']\s*,\s*\{`)
	seqTableName = regexp.MustCompile(`tableName\s*:\s*["'](\w+)["']`)
	drizzleRe    = regexp.MustCompile(`(?:pgTable|mysqlTable|sqliteTable)\(\s*["'](\w+)["']\s*,\s*\{`)
	drizzleColRe = regexp.MustCompile(`^\s*(\w+)\s*:\s*(\w+)\(\s*(?:["'](\w+)["'])?`)
)

// objectKeys collects depth-1 keys of the object literal opened on line i.
func objectKeys(ls []string, i int, keyRe *regexp.Regexp) ([]model.Field, int) {
	var fields []model.Field
	depth := strings.Count(ls[i], "{") - strings.Count(ls[i], "}")
	j := i + 1
	for ; j < len(ls) && depth > 0; j++ {
		if depth == 1 {
			if m := keyRe.FindStringSubmatch(ls[j]); m != nil {
				name := m[1]
				if len(m) > 3 && m[3] != "" {
					name = m[3] // drizzle: the column name argument
				}
				fields = append(fields, model.Field{Name: name, Type: m[2], Line: j + 1})
			}
		}
		depth += strings.Count(ls[j], "{") - strings.Count(ls[j], "}")
	}
	return fields, j
}

func sequelize(ls []string) []model.Store {
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		name, kind := "", ""
		if m := seqDefineRe.FindStringSubmatch(ls[i]); m != nil {
			name, kind = m[1], "sequelize-model"
		} else if m := seqCreateRe.FindStringSubmatch(ls[i]); m != nil {
			name, kind = m[1], "sequelize-migration"
		} else if m := seqInitRe.FindStringSubmatch(ls[i]); m != nil {
			name, kind = m[1], "sequelize-model"
		}
		if kind == "" {
			continue
		}
		isInit := seqInitRe.MatchString(ls[i])
		fields, end := objectKeys(ls, i, jsKeyRe)
		// Model.init({...}, { tableName: "x" }): the options object starts on
		// the line that closes the attributes and ends at the first ")".
		if isInit {
			for k := end - 1; k >= 0 && k < len(ls) && k < end+5; k++ {
				if tm := seqTableName.FindStringSubmatch(ls[k]); tm != nil {
					name = tm[1]
					break
				}
				if k >= end && strings.Contains(ls[k], ")") {
					break
				}
			}
		}
		if len(fields) > 0 {
			out = append(out, model.Store{Name: name, Kind: kind, Line: i + 1, Fields: fields})
		}
		i = end - 1
	}
	return out
}

func drizzle(ls []string) []model.Store {
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		m := drizzleRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		fields, end := objectKeys(ls, i, drizzleColRe)
		if len(fields) > 0 {
			out = append(out, model.Store{Name: m[1], Kind: "drizzle-table", Line: i + 1, Fields: fields})
		}
		i = end - 1
	}
	return out
}

// ------------------------------------------------------- Laravel (PHP)

var (
	laravelSchemaRe = regexp.MustCompile(`Schema::(create|table)\(\s*["'](\w+)["']`)
	laravelColRe    = regexp.MustCompile(`\$table->(\w+)\(\s*["'](\w+)["']`)
	laravelSkip     = map[string]bool{"index": true, "unique": true, "primary": true, "foreign": true, "dropColumn": true,
		"dropIndex": true, "dropUnique": true, "dropForeign": true, "renameColumn": true, "spatialIndex": true, "fullText": true}
)

// Laravel parses Schema::create / Schema::table migrations.
func Laravel(data []byte) []model.Store {
	ls := lines(data)
	var out []model.Store
	for i := 0; i < len(ls); i++ {
		m := laravelSchemaRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		st := model.Store{Name: m[2], Kind: "laravel-migration", Line: i + 1}
		depth := 0
		started := false
		for j := i; j < len(ls); j++ {
			for _, cm := range laravelColRe.FindAllStringSubmatch(ls[j], -1) {
				if !laravelSkip[cm[1]] {
					st.Fields = append(st.Fields, model.Field{Name: cm[2], Type: cm[1], Line: j + 1})
				}
			}
			depth += strings.Count(ls[j], "{") - strings.Count(ls[j], "}")
			if strings.Contains(ls[j], "{") {
				started = true
			}
			if started && depth <= 0 {
				i = j
				break
			}
		}
		if len(st.Fields) > 0 {
			out = append(out, st)
		}
	}
	return out
}

// ------------------------------------------------- EF Core / C# entities

var (
	csTableRe = regexp.MustCompile(`\[Table\(\s*"(\w+)"`)
	csClassRe = regexp.MustCompile(`\bclass\s+(\w+)`)
	csPropRe  = regexp.MustCompile(`^\s*public\s+(?:virtual\s+|required\s+)*([\w<>?,\[\] ]+?)\s+(\w+)\s*\{\s*get;`)
	csDbSetRe = regexp.MustCompile(`DbSet<(\w+)>`)
	csEntDir  = regexp.MustCompile(`(?i)(entities|entity|models|domain)`)
)

// EFCore parses C# entity classes: classes with [Table], classes named in
// a DbSet<> in the same file, or any class in an Entities/Models/Domain
// file whose properties are auto-properties.
func EFCore(data []byte) []model.Store { return efcore(data, "") }

func efcore(data []byte, rel string) []model.Store {
	ls := lines(data)
	sets := map[string]bool{}
	for _, m := range csDbSetRe.FindAllStringSubmatch(string(data), -1) {
		sets[m[1]] = true
	}
	var out []model.Store
	table := ""
	for i := 0; i < len(ls); i++ {
		if tm := csTableRe.FindStringSubmatch(ls[i]); tm != nil {
			table = tm[1]
			continue
		}
		m := csClassRe.FindStringSubmatch(ls[i])
		if m == nil {
			continue
		}
		name := m[1]
		entity := table != "" || sets[name] || csEntDir.MatchString(rel) || strings.Contains(string(data), "using Microsoft.EntityFrameworkCore") && !strings.HasSuffix(name, "Context")
		st := model.Store{Name: name, Kind: "efcore-entity", Line: i + 1}
		if table != "" {
			st.Name = table
		}
		table = ""
		depth := 0
		started := false
		for j := i; j < len(ls); j++ {
			if started && depth == 1 {
				if pm := csPropRe.FindStringSubmatch(ls[j]); pm != nil && !strings.Contains(pm[1], "DbSet<") {
					st.Fields = append(st.Fields, model.Field{Name: pm[2], Type: strings.TrimSpace(pm[1]), Line: j + 1})
				}
			}
			depth += strings.Count(ls[j], "{") - strings.Count(ls[j], "}")
			if strings.Contains(ls[j], "{") {
				started = true
			}
			if started && depth <= 0 {
				i = j
				break
			}
		}
		if entity && len(st.Fields) > 0 {
			out = append(out, st)
		}
	}
	return out
}
