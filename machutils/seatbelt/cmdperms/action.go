// Copyright 2026 cloudeng llc. All rights reserved.
// Use of this source code is governed by the Apache-2.0
// license that can be found in the LICENSE file.

package cmdperms

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"cloudeng.io/cmdutil/permissions"
	"cloudeng.io/macos/machutils/seatbelt/sbpl"
)

type actionTableKey struct{}

// actionPermission is the compiled form of action(...), permitting (or
// denying) child process execution for commands matching the same permissions
// as the parent action.
type actionPermission struct {
	raw          []string
	execPatterns []string
	table        map[string][]string
}

// Kind returns [permissions.KindAction].
func (*actionPermission) Kind() string { return permissions.KindAction }

// String renders the permission as the expression it was written as.
func (p *actionPermission) String() string { return expr(permissions.FuncAction, p.raw) }

// Args validates and records the action patterns and resolves any named child
// action executable patterns from the compile-time action table.
func (p *actionPermission) Args(args ...string) error {
	if err := requireArgs(permissions.FuncAction, args); err != nil {
		return err
	}
	var execPatterns []string
	for _, pat := range args {
		if pat == "" {
			return fmt.Errorf("%s: empty regex", permissions.FuncAction)
		}
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("%s: invalid regex %q: %w", permissions.FuncAction, pat, err)
		}
		if resolved, ok := p.table[pat]; ok {
			for _, ep := range resolved {
				if _, err := regexp.Compile(ep); err != nil {
					return fmt.Errorf("%s: invalid resolved regex %q: %w", permissions.FuncAction, ep, err)
				}
				execPatterns = append(execPatterns, ep)
			}
			continue
		}
		if !isExecutableOnlyRegex(pat) {
			return fmt.Errorf("%s: %w: %q must name an allow action with identical permissions or an executable-only absolute path regex",
				permissions.FuncAction, ErrCannotEnforce, pat)
		}
		execPatterns = append(execPatterns, pat)
	}
	slices.Sort(execPatterns)
	execPatterns = slices.Compact(execPatterns)
	if _, err := sbpl.DenyExecRegex(execPatterns...); err != nil {
		return fmt.Errorf("%s: %w", permissions.FuncAction, err)
	}
	p.raw = append([]string(nil), args...)
	p.execPatterns = execPatterns
	return nil
}

// Allow renders the SBPL rules permitting child spawning and execution of the
// resolved executable patterns.
func (p *actionPermission) Allow() (string, error) {
	return sbpl.InvocationsRegex(true, p.execPatterns...)
}

// Deny renders the SBPL rules withholding execution of the resolved executable
// patterns.
func (p *actionPermission) Deny() (string, error) {
	return sbpl.DenyExecRegex(p.execPatterns...)
}

func newAction(ctx context.Context, _ ...any) (*actionPermission, error) {
	table, _ := ctx.Value(actionTableKey{}).(map[string][]string)
	return &actionPermission{table: table}, nil
}

// prepareConfig clones cfg, exposes named allow actions for use('action-name'),
// and resolves/validates action(...) references so that child actions never
// narrow or grow the parent's permissions or constrain arguments that SBPL
// cannot enforce.
func prepareConfigWithResolved(cfg *permissions.Config) (*permissions.Config, map[string][]string, map[string]expandedActionPerms, error) {
	cloned := cfg.Clone()
	for _, spec := range cloned.Allow {
		if spec.Name == "" {
			continue
		}
		if _, exists := cloned.Permissions[spec.Name]; !exists {
			cloned.AddPermission(spec.Name, spec.Permissions...)
		}
	}

	resolved := make(map[string]expandedActionPerms, len(cloned.Allow))
	for i, spec := range cloned.Allow {
		exp, err := expandActionPerms(cloned, spec.Permissions)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("action[%d] (%s): %w", i, spec.NameOrMatch(), err)
		}
		resolved[specKey(i, spec)] = exp
	}

	table := make(map[string][]string)
	for i, spec := range cloned.Allow {
		parentPerms := resolved[specKey(i, spec)]
		for _, act := range parentPerms.actions {
			for _, pat := range act.args {
				eps, err := resolveActionPattern(cloned, resolved, i, parentPerms, pat, act.deny)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("action[%d] (%s): %w", i, spec.NameOrMatch(), err)
				}
				table[pat] = append(table[pat], eps...)
			}
		}
	}
	for k, v := range table {
		slices.Sort(v)
		table[k] = slices.Compact(v)
	}
	return cloned, table, resolved, nil
}

func filterScopedConfig(cloned *permissions.Config, resolved map[string]expandedActionPerms, scope Scope) error {
	if scope.Action != "" {
		return filterByAction(cloned, scope.Action)
	}
	if scope.ParentAction != "" {
		return filterByParentAction(cloned, resolved, scope.ParentAction)
	}
	return nil
}

func filterByAction(cloned *permissions.Config, action string) error {
	var filtered []permissions.ActionSpec
	for _, spec := range cloned.Allow {
		if spec.Name == action {
			filtered = append(filtered, spec)
		}
	}
	if len(filtered) == 0 {
		return fmt.Errorf("unknown allow action %q", action)
	}
	cloned.Allow = filtered
	return nil
}

func filterByParentAction(cloned *permissions.Config, resolved map[string]expandedActionPerms, parentAction string) error {
	allowed := make([]bool, len(cloned.Allow))
	denied := make([]bool, len(cloned.Allow))
	foundParent := false
	for i, spec := range cloned.Allow {
		if spec.Name != parentAction {
			continue
		}
		foundParent = true
		if err := markParentActionChildren(cloned.Allow, resolved[specKey(i, spec)], allowed, denied); err != nil {
			return err
		}
	}
	if !foundParent {
		return fmt.Errorf("unknown parent allow action %q", parentAction)
	}
	var filtered []permissions.ActionSpec
	for j, spec := range cloned.Allow {
		if allowed[j] && !denied[j] {
			filtered = append(filtered, spec)
		}
	}
	cloned.Allow = filtered
	return nil
}

// markParentActionChildren records which allow actions a parent's action(...)
// permissions reach.
//
// Only named allow actions are reached: a parent whose action(...) names an
// executable path regex rather than an action contributes nothing here, so
// scoping to that parent is narrower than what the parent itself permits. That
// is the safe direction - a scope that let through more than the parent does
// would defeat the point of asking for one.
func markParentActionChildren(allow []permissions.ActionSpec, parentPerms expandedActionPerms, allowed, denied []bool) error {
	for _, act := range parentPerms.actions {
		for _, pat := range act.args {
			re, err := compileActionPattern(pat)
			if err != nil {
				return err
			}
			for _, j := range matchingAllowActions(allow, re) {
				if act.deny {
					denied[j] = true
				} else {
					allowed[j] = true
				}
			}
		}
	}
	return nil
}

type parsedActionExpr struct {
	deny bool
	args []string
}

type expandedActionPerms struct {
	nonAction []string
	actions   []parsedActionExpr
}

func specKey(i int, spec permissions.ActionSpec) string {
	if spec.Name != "" {
		return spec.Name
	}
	return fmt.Sprintf("#%d", i)
}

func expandActionPerms(cfg *permissions.Config, exprs []string) (expandedActionPerms, error) {
	var out expandedActionPerms
	visiting := make(map[string]bool)
	if err := walkExpandedExprs(cfg, exprs, visiting, &out); err != nil {
		return expandedActionPerms{}, err
	}
	slices.Sort(out.nonAction)
	out.nonAction = slices.Compact(out.nonAction)
	return out, nil
}

func walkExpandedExprs(cfg *permissions.Config, list []string, visiting map[string]bool, out *expandedActionPerms) error {
	for _, raw := range list {
		name, args, deny, ok := parseSimpleExpr(raw)
		if !ok {
			out.nonAction = append(out.nonAction, strings.TrimSpace(raw))
			continue
		}
		switch {
		case name == "use" && !deny:
			if err := expandUseExprs(cfg, args, visiting, out); err != nil {
				return err
			}
		case name == permissions.FuncAction:
			out.actions = append(out.actions, parsedActionExpr{deny: deny, args: args})
		default:
			out.nonAction = append(out.nonAction, canonicalExpr(deny, name, args))
		}
	}
	return nil
}

func expandUseExprs(cfg *permissions.Config, targets []string, visiting map[string]bool, out *expandedActionPerms) error {
	for _, target := range targets {
		if visiting[target] {
			return fmt.Errorf("cyclic permission reference involving %q", target)
		}
		sub, exists := cfg.Permissions[target]
		if !exists {
			return fmt.Errorf("unknown named permission %q", target)
		}
		visiting[target] = true
		err := walkExpandedExprs(cfg, sub, visiting, out)
		delete(visiting, target)
		if err != nil {
			return err
		}
	}
	return nil
}

func resolveActionPattern(
	cfg *permissions.Config,
	resolved map[string]expandedActionPerms,
	parentIdx int,
	parentPerms expandedActionPerms,
	pat string,
	deny bool,
) ([]string, error) {
	re, err := compileActionPattern(pat)
	if err != nil {
		return nil, err
	}
	matchedAllow := matchingAllowActions(cfg.Allow, re)
	if deny {
		return resolveDenyActionPattern(cfg.Allow, matchedAllow, pat)
	}
	if len(matchedAllow) > 0 {
		return resolveMatchedAllowActions(cfg.Allow, resolved, parentIdx, parentPerms, matchedAllow)
	}
	return resolveDirectExecPattern(cfg.Deny, re, pat)
}

// compileActionPattern compiles the regex an action(...) permission names, so
// that every caller reports the same thing for the same bad pattern.
func compileActionPattern(pat string) (*regexp.Regexp, error) {
	if pat == "" {
		return nil, fmt.Errorf("%s: empty regex", permissions.FuncAction)
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid regex %q: %w", permissions.FuncAction, pat, err)
	}
	return re, nil
}

// matchingAllowActions returns the indices of the named allow actions whose
// name re matches. Only named actions can be matched: an action(...) naming an
// executable path rather than an action is resolved by
// [resolveDirectExecPattern] instead.
func matchingAllowActions(allow []permissions.ActionSpec, re *regexp.Regexp) []int {
	var matched []int
	for j, child := range allow {
		if child.Name != "" && re.MatchString(child.Name) {
			matched = append(matched, j)
		}
	}
	return matched
}

func resolveDenyActionPattern(allow []permissions.ActionSpec, matchedAllow []int, pat string) ([]string, error) {
	if len(matchedAllow) > 0 {
		eps := make([]string, 0, len(matchedAllow))
		for _, j := range matchedAllow {
			ep, ok := execPatternFromMatch(allow[j].Match)
			if !ok {
				return nil, fmt.Errorf("%s: %w: cannot withhold %q with argument restrictions",
					permissions.FuncAction, ErrCannotEnforce, pat)
			}
			eps = append(eps, ep)
		}
		return eps, nil
	}
	if !isExecutableOnlyRegex(pat) {
		return nil, fmt.Errorf("%s: %w: !action(%q) cannot enforce argument restrictions",
			permissions.FuncAction, ErrCannotEnforce, pat)
	}
	return []string{pat}, nil
}

func resolveMatchedAllowActions(
	allow []permissions.ActionSpec,
	resolved map[string]expandedActionPerms,
	parentIdx int,
	parentPerms expandedActionPerms,
	matchedAllow []int,
) ([]string, error) {
	eps := make([]string, 0, len(matchedAllow))
	for _, j := range matchedAllow {
		child := allow[j]
		ep, ok := execPatternFromMatch(child.Match)
		if !ok {
			return nil, fmt.Errorf("%s: %w: action %q restricts arguments which SBPL cannot enforce",
				permissions.FuncAction, ErrCannotEnforce, child.NameOrMatch())
		}
		if j != parentIdx {
			childPerms := resolved[specKey(j, child)]
			if !slices.Equal(parentPerms.nonAction, childPerms.nonAction) ||
				!actionsSubset(childPerms.actions, parentPerms.actions) {
				return nil, fmt.Errorf("%s: %w: subcommand %q must run with the same permissions as the parent",
					permissions.FuncAction, ErrCannotEnforce, child.NameOrMatch())
			}
		}
		eps = append(eps, ep)
	}
	return eps, nil
}

func resolveDirectExecPattern(deny []permissions.DenySpec, re *regexp.Regexp, pat string) ([]string, error) {
	if !isExecutableOnlyRegex(pat) {
		return nil, fmt.Errorf("%s: %w: %q must name an allow action or an executable-only absolute path regex",
			permissions.FuncAction, ErrCannotEnforce, pat)
	}
	for _, d := range deny {
		if (d.Name != "" && re.MatchString(d.Name)) ||
			d.Match.Command == pat || d.Match.Program == pat {
			return nil, fmt.Errorf("%s: %w: %q conflicts with deny action %q",
				permissions.FuncAction, ErrCannotEnforce, pat, d.NameOrMatch())
		}
	}
	return []string{pat}, nil
}

func actionsSubset(sub, sup []parsedActionExpr) bool {
	if len(sub) == 0 {
		return true
	}
	supSet := make(map[string]bool, len(sup))
	for _, a := range sup {
		for _, arg := range a.args {
			supSet[fmt.Sprintf("%v:%s", a.deny, arg)] = true
		}
	}
	for _, a := range sub {
		for _, arg := range a.args {
			if !supSet[fmt.Sprintf("%v:%s", a.deny, arg)] {
				return false
			}
		}
	}
	return true
}

func execPatternFromMatch(m permissions.ActionMatch) (string, bool) {
	if len(m.Args) > 0 {
		return "", false
	}
	pat := m.Program
	if pat == "" {
		pat = m.Command
	}
	if !isExecutableOnlyRegex(pat) {
		return "", false
	}
	return pat, true
}

func isExecutableOnlyRegex(pat string) bool {
	if !strings.HasPrefix(pat, "^/") && !strings.HasPrefix(pat, "/") {
		return false
	}
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' {
			if i+1 < len(pat) && (pat[i+1] == 's' || pat[i+1] == 'S') {
				return false
			}
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			return false
		}
	}
	return true
}

func canonicalExpr(deny bool, name string, args []string) string {
	prefix := ""
	if deny {
		prefix = "!"
	}
	return prefix + expr(name, args)
}

func parseSimpleExpr(raw string) (name string, args []string, deny bool, ok bool) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "!") {
		deny = true
		s = strings.TrimSpace(s[1:])
	}
	openIdx := strings.IndexByte(s, '(')
	if openIdx <= 0 || !strings.HasSuffix(s, ")") {
		return "", nil, false, false
	}
	name = strings.TrimSpace(s[:openIdx])
	inner := strings.TrimSpace(s[openIdx+1 : len(s)-1])
	if inner == "" {
		return name, nil, deny, true
	}
	var err error
	args, err = splitArgs(inner)
	if err != nil {
		return "", nil, false, false
	}
	return name, args, deny, true
}

func splitArgs(inner string) ([]string, error) {
	var args []string
	i := 0
	for i < len(inner) {
		i = skipArgSpace(inner, i)
		if i >= len(inner) {
			break
		}
		var arg string
		var err error
		if inner[i] == '\'' || inner[i] == '"' {
			arg, i, err = parseQuotedArg(inner, i)
			if err != nil {
				return nil, err
			}
		} else {
			start := i
			for i < len(inner) && inner[i] != ',' {
				i++
			}
			arg = strings.TrimSpace(inner[start:i])
		}
		args = append(args, arg)
		i = skipArgSpace(inner, i)
		if i < len(inner) {
			if inner[i] != ',' {
				return nil, fmt.Errorf("expected ','")
			}
			i++
		}
	}
	return args, nil
}

func skipArgSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func parseQuotedArg(s string, i int) (string, int, error) {
	q := s[i]
	i++
	var b strings.Builder
	for i < len(s) {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '\\' || next == q {
				b.WriteByte(next)
			} else {
				b.WriteByte('\\')
				b.WriteByte(next)
			}
			i += 2
			continue
		}
		if c == q {
			return b.String(), i + 1, nil
		}
		b.WriteByte(c)
		i++
	}
	return "", i, fmt.Errorf("unterminated quote")
}
