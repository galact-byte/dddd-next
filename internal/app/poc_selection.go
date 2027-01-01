package app

import (
	"context"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"dddd-next/internal/scanner/pocmap"
)

// Diagnostic checks stop on walk errors; scanning keeps its best-effort index.
func indexTemplates(ctx context.Context, root string, strict bool) (map[string]string, error) {
	index := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if strict {
				return err
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") {
			name := strings.ToLower(strings.TrimSuffix(entry.Name(), ".yaml"))
			if _, exists := index[name]; !exists {
				index[name] = path
			}
		}
		return nil
	})
	return index, err
}

func (p *Pipeline) resolvePOCTargets(fpHits map[string][]string, liveURLs ...string) map[string][]string {
	if !p.cfg.DisableGeneralPoc && len(liveURLs) > 0 {
		// General checks depend on liveness, not on product identification.
		// Keep synthetic targets out of the caller's product fingerprint map.
		targets := make(map[string][]string, len(fpHits)+len(liveURLs))
		for target, names := range fpHits {
			targets[target] = names
		}
		for _, target := range liveURLs {
			if u, err := url.Parse(target); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
				if _, exists := targets[target]; !exists {
					targets[target] = nil
				}
			}
		}
		fpHits = targets
	}
	if len(fpHits) == 0 {
		return nil
	}
	m, err := pocmap.Load(p.workflowYamlPath())
	if err != nil {
		warnf("pocmap: %v; skipping precise scan\n", err)
		return nil
	}
	namesByTarget, stats := m.ResolveNamesByTarget(fpHits, !p.cfg.DisableGeneralPoc)
	namesByTarget = filterTargetPOCNamesByQuery(namesByTarget, p.cfg.PocName)
	if len(namesByTarget) == 0 {
		return nil
	}

	idx := p.freshTemplateIndex()
	legacyDir := p.legacyPOCDir()
	resolved := make(map[string][]string, len(namesByTarget))
	pathCache := make(map[string]string)
	uniquePaths := make(map[string]struct{})
	var fresh, legacy, missing int

	resolvePath := func(name string) string {
		if path, ok := pathCache[name]; ok {
			return path
		}
		path := ""
		if p, ok := idx[strings.ToLower(name)]; ok {
			path = p
			fresh++
		} else {
			lp := filepath.Join(legacyDir, name+".yaml")
			if info, statErr := os.Stat(lp); statErr == nil && !info.IsDir() {
				path = lp
				legacy++
			}
		}
		if path == "" {
			missing++
		}
		pathCache[name] = path
		return path
	}

	for target, names := range namesByTarget {
		seen := make(map[string]struct{}, len(names))
		for _, name := range names {
			path := resolvePath(name)
			if path == "" {
				continue
			}
			if _, dup := seen[path]; dup {
				continue
			}
			seen[path] = struct{}{}
			resolved[target] = append(resolved[target], path)
			uniquePaths[path] = struct{}{}
		}
		if len(resolved[target]) == 0 {
			delete(resolved, target)
			continue
		}
	}
	resolved = deduplicateSessionRedirectPOCTargets(resolved)
	if len(resolved) == 0 {
		return nil
	}

	infof("poc mapping: %d product hit(s) -> %d target(s) / %d unique POC(s) [%d updated, %d legacy, %d unavailable]\n",
		stats.MatchedNames, len(resolved), len(uniquePaths), fresh, legacy, missing)
	return resolved
}

func deduplicateSessionRedirectPOCTargets(targetPOCs map[string][]string) map[string][]string {
	if len(targetPOCs) == 0 {
		return targetPOCs
	}
	out := make(map[string][]string, len(targetPOCs))
	sessionChildren := make(map[string]string)
	for target, templates := range targetPOCs {
		normalized, root, hadPathParams := normalizeSessionPOCTarget(target)
		mergePOCTemplates(out, normalized, templates)
		if hadPathParams && normalized != "" && root != "" && normalized != root {
			sessionChildren[normalized] = root
		}
	}
	for child, root := range sessionChildren {
		if containsAllTemplates(out[root], out[child]) {
			delete(out, child)
		}
	}
	for target := range out {
		sort.Strings(out[target])
	}
	return out
}

func normalizeSessionPOCTarget(raw string) (target, root string, hadPathParams bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw, "", false
	}
	root = u.Scheme + "://" + u.Host
	hadPathParams = strings.Contains(u.Path, ";")
	if !hadPathParams {
		return raw, root, false
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = stripPathParams(u.Path)
	return u.String(), root, true
}

func mergePOCTemplates(dst map[string][]string, target string, templates []string) {
	if target == "" || len(templates) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(dst[target])+len(templates))
	for _, existing := range dst[target] {
		seen[existing] = struct{}{}
	}
	for _, tmpl := range templates {
		if tmpl == "" {
			continue
		}
		if _, ok := seen[tmpl]; ok {
			continue
		}
		seen[tmpl] = struct{}{}
		dst[target] = append(dst[target], tmpl)
	}
}

func containsAllTemplates(haystack, needles []string) bool {
	if len(needles) == 0 {
		return true
	}
	if len(haystack) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(haystack))
	for _, tmpl := range haystack {
		seen[tmpl] = struct{}{}
	}
	for _, tmpl := range needles {
		if _, ok := seen[tmpl]; !ok {
			return false
		}
	}
	return true
}

func (p *Pipeline) resolvePOCsByQuery(query string) []string {
	terms := pocQueryTerms(query)
	if len(terms) == 0 {
		return nil
	}

	type candidate struct {
		base string
		path string
	}
	var candidates []candidate
	seenBases := make(map[string]struct{})

	for base, path := range p.freshTemplateIndex() {
		if !pocNameMatchesAny(base, terms) {
			continue
		}
		candidates = append(candidates, candidate{base: base, path: path})
		seenBases[base] = struct{}{}
	}

	legacyDir := p.legacyPOCDir()
	_ = filepath.WalkDir(legacyDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".yaml") {
			return nil
		}
		base := strings.ToLower(strings.TrimSuffix(d.Name(), ".yaml"))
		if !pocNameMatchesAny(base, terms) {
			return nil
		}
		if _, ok := seenBases[base]; ok {
			return nil
		}
		candidates = append(candidates, candidate{base: base, path: path})
		seenBases[base] = struct{}{}
		return nil
	})

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].base < candidates[j].base
	})
	out := make([]string, len(candidates))
	for i, c := range candidates {
		out[i] = c.path
	}
	return out
}

func directPOCTargets(urls []string) []string {
	return dedup(stripPaths(urls))
}

type preciseNucleiGroup struct {
	targets   []string
	templates []string
}

func groupTargetsByTemplates(targetPOCs map[string][]string) []preciseNucleiGroup {
	byKey := make(map[string]*preciseNucleiGroup)
	for target, templates := range targetPOCs {
		if target == "" || len(templates) == 0 {
			continue
		}
		copied := append([]string(nil), templates...)
		sort.Strings(copied)
		key := strings.Join(copied, "\x00")
		group := byKey[key]
		if group == nil {
			group = &preciseNucleiGroup{templates: copied}
			byKey[key] = group
		}
		group.targets = append(group.targets, target)
	}

	out := make([]preciseNucleiGroup, 0, len(byKey))
	for _, group := range byKey {
		sort.Strings(group.targets)
		out = append(out, *group)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.Join(out[i].templates, "\x00") < strings.Join(out[j].templates, "\x00")
	})
	return out
}

func filterTargetPOCNamesByQuery(targetNames map[string][]string, query string) map[string][]string {
	query = strings.TrimSpace(query)
	if query == "" {
		return targetNames
	}
	out := make(map[string][]string, len(targetNames))
	for target, names := range targetNames {
		filtered := filterPOCNamesByQuery(names, query)
		if len(filtered) == 0 {
			continue
		}
		out[target] = filtered
	}
	return out
}

// freshTemplateIndex lazily builds a basename->path index of the updated
// nuclei-templates dir (the one `dddd update` maintains). Returns an empty map
// when that dir is absent, so precise mode degrades to legacy-only. Built once
// and cached; the walk only stats directory entries, not file contents.
func (p *Pipeline) freshTemplateIndex() map[string]string {
	if p.freshIdxBuilt {
		return p.freshIdx
	}
	p.freshIdxBuilt = true
	p.freshIdx = make(map[string]string)
	dir := p.nucleiTemplateDir()
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		p.freshIdx, _ = indexTemplates(context.Background(), dir, false)
	}
	return p.freshIdx
}
