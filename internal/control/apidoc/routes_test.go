package apidoc

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type registration struct {
	Method      string
	Path        string
	Auth        string
	Permission  string
	SessionOnly bool
	Where       string
}

type sourcePackage struct {
	dir    string
	files  []*ast.File
	consts map[string]ast.Expr
}

type scanner struct {
	root     string
	fset     *token.FileSet
	packages map[string]*sourcePackage
}

const module = "wafcore/"

var wrappers = map[string]string{
	"Org":            "organization",
	"OrgWide":        "organization-wide",
	"Scoped":         "organization-header",
	"Session":        "session",
	"AnySession":     "any-session",
	"PendingSession": "mfa-pending",
	"public":         "public",
	"staff":          "staff",
}

func scanRoutes(root string, dirs ...string) ([]registration, error) {
	s := &scanner{root: root, fset: token.NewFileSet(), packages: map[string]*sourcePackage{}}
	var out []registration
	for _, top := range dirs {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, entry os.DirEntry, err error) error {
			if err != nil || !entry.IsDir() {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			pkg, err := s.load(filepath.ToSlash(rel))
			if err != nil {
				return err
			}
			found, err := s.registrations(pkg)
			out = append(out, found...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path+" "+out[i].Method < out[j].Path+" "+out[j].Method
	})
	return out, nil
}

func (s *scanner) load(dir string) (*sourcePackage, error) {
	if pkg, ok := s.packages[dir]; ok {
		return pkg, nil
	}
	entries, err := os.ReadDir(filepath.Join(s.root, dir))
	if err != nil {
		return nil, err
	}
	pkg := &sourcePackage{dir: dir, consts: map[string]ast.Expr{}}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(s.fset, filepath.Join(s.root, dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		pkg.files = append(pkg.files, file)
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.CONST {
				collectConsts(gen, pkg.consts)
			}
		}
	}
	s.packages[dir] = pkg
	return pkg, nil
}

func collectConsts(gen *ast.GenDecl, into map[string]ast.Expr) {
	for _, spec := range gen.Specs {
		value, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range value.Names {
			if i < len(value.Values) {
				into[name.Name] = value.Values[i]
			}
		}
	}
}

type scope struct {
	pkg    *sourcePackage
	file   *ast.File
	locals map[string]ast.Expr
}

func (s *scanner) registrations(pkg *sourcePackage) ([]registration, error) {
	var out []registration
	var failure error
	for _, file := range pkg.files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			sc := scope{pkg: pkg, file: file, locals: map[string]ast.Expr{}}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if stmt, ok := node.(*ast.DeclStmt); ok {
					if gen, ok := stmt.Decl.(*ast.GenDecl); ok && gen.Tok == token.CONST {
						collectConsts(gen, sc.locals)
					}
				}
				call, ok := node.(*ast.CallExpr)
				if !ok || failure != nil {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (selector.Sel.Name != "HandleFunc" && selector.Sel.Name != "Handle") {
					return true
				}
				receiver, ok := selector.X.(*ast.Ident)
				if !ok || receiver.Name == "agentMux" || len(call.Args) != 2 {
					return true
				}
				where := s.fset.Position(call.Pos()).String()
				if receiver.Name != "mux" {
					failure = fmt.Errorf("%s: route registered on %q; only mux (panel) and agentMux (agent) are known", where, receiver.Name)
					return true
				}
				pattern, err := s.text(sc, call.Args[0])
				if err != nil {
					failure = fmt.Errorf("%s: %w", where, err)
					return true
				}
				method, path, ok := strings.Cut(pattern, " ")
				if !ok {
					failure = fmt.Errorf("%s: pattern %q has no method", where, pattern)
					return true
				}
				if strings.HasPrefix(path, "/__test/") {
					return true
				}
				found := registration{Method: method, Path: path, Auth: "public", Where: where}
				if err := s.access(sc, call.Args[1], &found, true); err != nil {
					failure = fmt.Errorf("%s: %w", where, err)
					return true
				}
				out = append(out, found)
				return true
			})
		}
	}
	return out, failure
}

func (s *scanner) access(sc scope, expr ast.Expr, into *registration, top bool) error {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return nil
	}
	name := ""
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		name = fun.Name
	case *ast.SelectorExpr:
		name = fun.Sel.Name
	}
	if name == "interactive" && len(call.Args) == 1 {
		into.SessionOnly = true
		return s.access(sc, call.Args[0], into, false)
	}
	auth, known := wrappers[name]
	if !known {
		if top {
			return fmt.Errorf("handler wrapper %q is unknown to the document check", name)
		}
		return nil
	}
	into.Auth = auth
	inner := call.Args[len(call.Args)-1]
	if strings.HasPrefix(auth, "organization") {
		if len(call.Args) != 2 {
			return fmt.Errorf("%s expects a permission and a handler", name)
		}
		permission, err := s.text(sc, call.Args[0])
		if err != nil {
			return err
		}
		into.Permission = permission
	}
	return s.access(sc, inner, into, false)
}

func (s *scanner) text(sc scope, expr ast.Expr) (string, error) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", fmt.Errorf("literal %s is not a string", e.Value)
		}
		return strconv.Unquote(e.Value)
	case *ast.ParenExpr:
		return s.text(sc, e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", fmt.Errorf("operator %s in a route pattern", e.Op)
		}
		left, err := s.text(sc, e.X)
		if err != nil {
			return "", err
		}
		right, err := s.text(sc, e.Y)
		return left + right, err
	case *ast.Ident:
		if value, ok := sc.locals[e.Name]; ok {
			return s.text(scope{pkg: sc.pkg, file: sc.file, locals: map[string]ast.Expr{}}, value)
		}
		if value, ok := sc.pkg.consts[e.Name]; ok {
			return s.text(scope{pkg: sc.pkg, file: sc.file, locals: map[string]ast.Expr{}}, value)
		}
		return "", fmt.Errorf("%s is not a constant", e.Name)
	case *ast.SelectorExpr:
		qualifier, ok := e.X.(*ast.Ident)
		if !ok {
			return "", fmt.Errorf("selector %s is not a package constant", e.Sel.Name)
		}
		dir, err := importDir(sc.file, qualifier.Name)
		if err != nil {
			return "", err
		}
		pkg, err := s.load(dir)
		if err != nil {
			return "", err
		}
		value, ok := pkg.consts[e.Sel.Name]
		if !ok {
			return "", fmt.Errorf("%s.%s is not a constant", qualifier.Name, e.Sel.Name)
		}
		var file *ast.File
		if len(pkg.files) > 0 {
			file = pkg.files[0]
		}
		return s.text(scope{pkg: pkg, file: file, locals: map[string]ast.Expr{}}, value)
	}
	return "", fmt.Errorf("expression %T in a route pattern or permission is not a constant", expr)
}

func importDir(file *ast.File, name string) (string, error) {
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return "", err
		}
		local := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == name {
			if !strings.HasPrefix(path, module) {
				return "", fmt.Errorf("constant from %s is outside the module", path)
			}
			return strings.TrimPrefix(path, module), nil
		}
	}
	return "", fmt.Errorf("package %s is not imported", name)
}
