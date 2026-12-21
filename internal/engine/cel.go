package engine

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/checker"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"

	"wafcore/internal/policy"
)

const (
	maxExpressionCost = 1_000_000
	maxBodyKeys       = 128
)

const (
	integerShape = `^(0|-?[1-9][0-9]{0,17})$`
	controlShape = `[\x00-\x08\x0a-\x1f\x7f]`
	htmlShape    = `<[A-Za-z/!?]`
)

type check struct {
	program  cel.Program
	finding  finding
	param    int
	security bool
}

type sizes struct{}

func (sizes) EstimateSize(element checker.AstNode) *checker.SizeEstimate {
	path := element.Path()
	if len(path) == 0 {
		return nil
	}
	if path[0] == "body" {
		if len(path) == 1 {
			return &checker.SizeEstimate{Min: 0, Max: maxBodyKeys}
		}
		return &checker.SizeEstimate{Min: 0, Max: policy.MaxInspectedBody}
	}
	if path[0] != "query" && path[0] != "form" && path[0] != "path" && path[0] != "header" {
		return nil
	}
	switch len(path) {
	case 1:
		return &checker.SizeEstimate{Min: 0, Max: maxPairs}
	case 2:
		if path[1] == "@keys" {
			return &checker.SizeEstimate{Min: 1, Max: maxNameBytes}
		}
		return &checker.SizeEstimate{Min: 0, Max: maxPairs}
	default:
		return &checker.SizeEstimate{Min: 0, Max: maxValueBytes}
	}
}

func (s sizes) EstimateCallCost(function, overloadID string, target *checker.AstNode, args []checker.AstNode) *checker.CallEstimate {
	if function != promptFunction || len(args) != 1 {
		return nil
	}
	size := args[0].ComputedSize()
	if size == nil {
		size = s.EstimateSize(args[0])
	}
	limit := uint64(maxValueBytes)
	if size != nil {
		limit = size.Max
	}
	return &checker.CallEstimate{CostEstimate: checker.CostEstimate{Min: 1, Max: 1 + limit}}
}

func variables() []cel.EnvOption {
	lists := cel.MapType(cel.StringType, cel.ListType(cel.StringType))
	return []cel.EnvOption{
		cel.Variable("query", lists),
		cel.Variable("form", lists),
		cel.Variable("path", lists),
		cel.Variable("header", lists),
		cel.Variable("body", cel.MapType(cel.StringType, cel.DynType)),
	}
}

func newEnv() (*cel.Env, error) {
	return cel.NewEnv(append(variables(), cel.Function(promptFunction, cel.Overload(promptFunction+"_string", []*cel.Type{cel.StringType}, cel.BoolType, cel.UnaryBinding(promptBinding))))...)
}

func newRuleEnv() (*cel.Env, error) {
	return cel.NewEnv(variables()...)
}

const promptFunction = "prompt_injection"

func promptBinding(value ref.Val) ref.Val {
	text, ok := value.(types.String)
	if !ok {
		return types.False
	}
	return types.Bool(ScanPrompt(string(text)).Injection())
}

func compileExpr(env *cel.Env, expr string, options ...cel.ProgramOption) (cel.Program, error) {
	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, errors.New("expression could not be compiled: " + firstLine(issues.Err().Error()))
	}
	if ast.OutputType() != cel.BoolType {
		return nil, errors.New("expression does not produce a boolean")
	}
	cost, err := env.EstimateCost(ast, sizes{})
	if err != nil {
		return nil, errors.New("expression cost could not be estimated")
	}
	if cost.Max > maxExpressionCost {
		return nil, fmt.Errorf("expression cost exceeds the limit: %d", cost.Max)
	}
	return env.Program(ast, append([]cel.ProgramOption{cel.EvalOptions(cel.OptOptimize)}, options...)...)
}

func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	if len(line) > 160 {
		line = line[:160]
	}
	return line
}

func slug(name string) string {
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		default:
			out = append(out, '-')
		}
	}
	return strings.Trim(string(out), "-")
}

const (
	numberShape  = `^-?(0|[1-9][0-9]{0,17})(\.[0-9]{1,18})?$`
	booleanShape = `^(true|false)$`
)

type builder struct {
	env      *cel.Env
	index    int
	param    policy.Param
	field    string
	base     string
	revision int
	out      []check
}

func newBuilder(env *cel.Env, index int, p policy.Param, location string) (*builder, error) {
	revision := p.Revision
	if revision == 0 {
		revision = 1
	}
	base := slug(p.Name)
	if base == "" {
		return nil, fmt.Errorf("parameter name cannot be converted to a rule ID: %q", p.Name)
	}
	return &builder{env: env, index: index, param: p, field: fieldName(location, p.Name), base: base, revision: revision}, nil
}

func (b *builder) add(kind, expr string, security bool, family string) error {
	program, err := compileExpr(b.env, expr)
	if err != nil {
		return fmt.Errorf("%s %s rule: %w", b.param.Name, kind, err)
	}
	f := finding{
		origin:   OriginValidation,
		severity: SeverityLow,
		reason:   strings.ToUpper(strings.ReplaceAll(b.base, "-", "_")) + "_" + strings.ToUpper(kind),
		rule:     b.base + "-" + kind + "-v" + strconv.Itoa(b.revision),
		field:    b.field,
		status:   400,
	}
	if security {
		f.origin, f.severity, f.family, f.status = OriginSecurity, SeverityHigh, family, 403
		f.reason = "SECURITY_" + strings.ToUpper(family)
	}
	b.out = append(b.out, check{program: program, finding: f, param: b.index, security: security})
	return nil
}

func jsonChecks(env *cel.Env, index int, p policy.Param) ([]check, error) {
	b, err := newBuilder(env, index, p, "body")
	if err != nil {
		return nil, err
	}
	key := strconv.Quote(p.Name)
	ref := "body[" + key + "]"
	absent := "!(" + key + " in body) || "
	steps := []struct {
		kind, expr string
		security   bool
		family     string
	}{}
	push := func(kind, expr string, security bool, family string) {
		steps = append(steps, struct {
			kind, expr string
			security   bool
			family     string
		}{kind, expr, security, family})
	}
	if p.Required {
		push("required", key+" in body", false, "")
	}
	switch p.Type {
	case "string":
		push("type", absent+"type("+ref+") == string", false, "")
		if p.MinLength != nil || p.MaxLength != nil {
			parts := []string{}
			if p.MinLength != nil {
				parts = append(parts, "size("+ref+") >= "+strconv.Itoa(*p.MinLength))
			}
			if p.MaxLength != nil {
				parts = append(parts, "size("+ref+") <= "+strconv.Itoa(*p.MaxLength))
			}
			push("length", absent+"("+strings.Join(parts, " && ")+")", false, "")
		}
		for _, class := range p.Deny {
			if class == "control" {
				push("control", absent+"!"+ref+".matches("+strconv.Quote(controlShape)+")", false, "")
			}
		}
		if p.Pattern != "" {
			push("pattern", absent+ref+".matches("+strconv.Quote("^(?:"+p.Pattern+")$")+")", false, "")
		}
		if len(p.Enum) > 0 {
			quoted := make([]string, len(p.Enum))
			for i, value := range p.Enum {
				quoted[i] = strconv.Quote(value)
			}
			push("enum", absent+ref+" in ["+strings.Join(quoted, ", ")+"]", false, "")
		}
		for _, class := range p.Deny {
			if class == "html_tag" {
				push("html", absent+"type("+ref+") != string || !"+ref+".matches("+strconv.Quote(htmlShape)+")", true, "xss")
			}
			if class == policy.DenyPromptInjection {
				push("prompt", absent+"type("+ref+") != string || !"+promptFunction+"("+ref+")", true, PromptFamily)
			}
		}
	case "integer":
		push("type", absent+"type("+ref+") == int", false, "")
		if p.Minimum != nil || p.Maximum != nil {
			parts := []string{}
			if p.Minimum != nil {
				parts = append(parts, ref+" >= "+strconv.FormatInt(*p.Minimum, 10))
			}
			if p.Maximum != nil {
				parts = append(parts, ref+" <= "+strconv.FormatInt(*p.Maximum, 10))
			}
			push("range", absent+"("+strings.Join(parts, " && ")+")", false, "")
		}
	case "number":
		push("type", absent+"(type("+ref+") == int || type("+ref+") == double)", false, "")
		if p.Minimum != nil || p.Maximum != nil {
			parts := []string{}
			if p.Minimum != nil {
				parts = append(parts, "double("+ref+") >= "+strconv.FormatInt(*p.Minimum, 10)+".0")
			}
			if p.Maximum != nil {
				parts = append(parts, "double("+ref+") <= "+strconv.FormatInt(*p.Maximum, 10)+".0")
			}
			push("range", absent+"("+strings.Join(parts, " && ")+")", false, "")
		}
	case "boolean":
		push("type", absent+"type("+ref+") == bool", false, "")
	}
	for _, step := range steps {
		if err := b.add(step.kind, step.expr, step.security, step.family); err != nil {
			return nil, err
		}
	}
	return b.out, nil
}

func paramChecks(env *cel.Env, index int, p policy.Param, container, location string) ([]check, error) {
	b, err := newBuilder(env, index, p, location)
	if err != nil {
		return nil, err
	}
	ref := container + "[" + strconv.Quote(p.Name) + "]"
	add := b.add
	if p.Required {
		if err := add("required", "size("+ref+") >= 1", false, ""); err != nil {
			return nil, err
		}
	}
	if !p.Multi {
		if err := add("single", "size("+ref+") <= 1", false, ""); err != nil {
			return nil, err
		}
	}
	switch p.Type {
	case "boolean":
		if err := add("type", ref+".all(v, v.matches("+strconv.Quote(booleanShape)+"))", false, ""); err != nil {
			return nil, err
		}
	case "number":
		if err := add("type", ref+".all(v, v.matches("+strconv.Quote(numberShape)+"))", false, ""); err != nil {
			return nil, err
		}
		if p.Minimum != nil || p.Maximum != nil {
			parts := []string{}
			if p.Minimum != nil {
				parts = append(parts, "double(v) >= "+strconv.FormatInt(*p.Minimum, 10)+".0")
			}
			if p.Maximum != nil {
				parts = append(parts, "double(v) <= "+strconv.FormatInt(*p.Maximum, 10)+".0")
			}
			if err := add("range", ref+".all(v, "+strings.Join(parts, " && ")+")", false, ""); err != nil {
				return nil, err
			}
		}
	case "integer":
		if err := add("type", ref+".all(v, v.matches("+strconv.Quote(integerShape)+"))", false, ""); err != nil {
			return nil, err
		}
		if p.Minimum != nil || p.Maximum != nil {
			parts := []string{}
			if p.Minimum != nil {
				parts = append(parts, "int(v) >= "+strconv.FormatInt(*p.Minimum, 10))
			}
			if p.Maximum != nil {
				parts = append(parts, "int(v) <= "+strconv.FormatInt(*p.Maximum, 10))
			}
			if err := add("range", ref+".all(v, "+strings.Join(parts, " && ")+")", false, ""); err != nil {
				return nil, err
			}
		}
	case "string":
		if p.MinLength != nil || p.MaxLength != nil {
			parts := []string{}
			if p.MinLength != nil {
				parts = append(parts, "size(v) >= "+strconv.Itoa(*p.MinLength))
			}
			if p.MaxLength != nil {
				parts = append(parts, "size(v) <= "+strconv.Itoa(*p.MaxLength))
			}
			if err := add("length", ref+".all(v, "+strings.Join(parts, " && ")+")", false, ""); err != nil {
				return nil, err
			}
		}
		for _, class := range p.Deny {
			if class == "control" {
				if err := add("control", "!"+ref+".exists(v, v.matches("+strconv.Quote(controlShape)+"))", false, ""); err != nil {
					return nil, err
				}
			}
		}
		if p.Pattern != "" {
			if err := add("pattern", ref+".all(v, v.matches("+strconv.Quote("^(?:"+p.Pattern+")$")+"))", false, ""); err != nil {
				return nil, err
			}
		}
		for _, class := range p.Deny {
			if class == "html_tag" {
				if err := add("html", "!"+ref+".exists(v, v.matches("+strconv.Quote(htmlShape)+"))", true, "xss"); err != nil {
					return nil, err
				}
			}
			if class == policy.DenyPromptInjection {
				if err := add("prompt", "!"+ref+".exists(v, "+promptFunction+"(v))", true, PromptFamily); err != nil {
					return nil, err
				}
			}
		}
	}
	if len(p.Enum) > 0 {
		quoted := make([]string, len(p.Enum))
		for i, value := range p.Enum {
			quoted[i] = strconv.Quote(value)
		}
		if err := add("enum", ref+".all(v, v in ["+strings.Join(quoted, ", ")+"])", false, ""); err != nil {
			return nil, err
		}
	}
	return b.out, nil
}

func ruleCheck(env *cel.Env, rule policy.Rule) (check, error) {
	program, err := compileExpr(env, rule.Expr, cel.CostLimit(maxExpressionCost))
	if err != nil {
		return check{}, fmt.Errorf("rule %s: %w", rule.ID, err)
	}
	f := finding{origin: OriginValidation, severity: SeverityLow, reason: rule.Reason, rule: rule.ID, field: rule.Field, status: 400}
	security := rule.Kind == "security"
	if security {
		f.origin, f.severity, f.family, f.status = OriginSecurity, rule.Severity, rule.Family, 403
	}
	return check{program: program, finding: f, param: -1, security: security}, nil
}

type activation struct {
	query  ref.Val
	form   ref.Val
	body   ref.Val
	path   ref.Val
	header ref.Val
}

var emptyMap = types.NewStringInterfaceMap(types.DefaultTypeAdapter, map[string]any{})

func (a *activation) ResolveName(name string) (any, bool) {
	var value ref.Val
	switch name {
	case "query":
		value = a.query
	case "form":
		value = a.form
	case "body":
		value = a.body
	case "path":
		value = a.path
	case "header":
		value = a.header
	default:
		return nil, false
	}
	if value == nil {
		return emptyMap, true
	}
	return value, true
}

func (a *activation) Parent() interpreter.Activation {
	return nil
}

func queryValue(values map[string]any) ref.Val {
	return types.NewStringInterfaceMap(types.DefaultTypeAdapter, values)
}

func stringList(values []string) ref.Val {
	return types.NewStringList(types.DefaultTypeAdapter, values)
}

func passes(program cel.Program, vars *activation) bool {
	out, _, err := program.Eval(vars)
	if err != nil {
		return false
	}
	return out == types.True
}
