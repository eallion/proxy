package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/eallion/proxy/internal/config"
)

type gitReleaseAsset struct {
	Name          string `json:"name"`
	Size          int64  `json:"size,omitempty"`
	DownloadCount int64  `json:"download_count,omitempty"`
	DownloadURL   string `json:"download_url"`
	ContentType   string `json:"content_type,omitempty"`
}

type gitReleaseSummary struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	Prerelease  bool   `json:"prerelease,omitempty"`
}

type gitReleaseInspectResult struct {
	Platform       string              `json:"platform"`
	Repo           string              `json:"repo"`
	TagName        string              `json:"tag_name"`
	Name           string              `json:"name,omitempty"`
	PublishedAt    string              `json:"published_at,omitempty"`
	HTMLURL        string              `json:"html_url,omitempty"`
	Releases       []gitReleaseSummary `json:"releases"`
	Assets         []gitReleaseAsset   `json:"assets"`
	SourceArchives []gitReleaseAsset   `json:"source_archives"`
}

type gitReleaseTarget struct {
	Platform   string
	Scheme     string
	Host       string
	Repo       string
	Tag        string
	WantsLatest bool
}

func (a *APIHandler) handleInspectGitRelease(w http.ResponseWriter, r *http.Request) {
	rawURL := strings.TrimSpace(r.URL.Query().Get("url"))
	if rawURL == "" {
		writeJSONError(w, http.StatusBadRequest, "missing url query parameter")
		return
	}
	fallbackUpstream := strings.TrimSpace(r.URL.Query().Get("upstream"))
	overrideTag := strings.TrimSpace(r.URL.Query().Get("tag"))

	snap := a.store.Snapshot()
	target, err := parseGitReleaseTarget(rawURL, fallbackUpstream, overrideTag, snap)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var client *http.Client
	if a.tm != nil {
		client = a.tm.MetaClient()
	} else {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	var result *gitReleaseInspectResult

	switch target.Platform {
	case "github":
		baseAPI := a.releaseBaseOverride(target.Host, "https://api.github.com")
		result, err = inspectGitHubRelease(r.Context(), client, baseAPI, target)
	case "gitlab":
		baseAPI := a.releaseBaseOverride(target.Host, target.Scheme+"://"+target.Host)
		result, err = inspectGitLabRelease(r.Context(), client, baseAPI, target)
	case "bitbucket":
		baseAPI := a.releaseBaseOverride(target.Host, "https://api.bitbucket.org")
		result, err = inspectBitbucketDownloads(r.Context(), client, baseAPI, target)
	default:
		baseAPI := a.releaseBaseOverride(target.Host, target.Scheme+"://"+target.Host)
		result, err = inspectForgejoRelease(r.Context(), client, baseAPI, target)
	}

	if err != nil {
		var statusErr *upstreamHTTPError
		if errors.As(err, &statusErr) {
			code := http.StatusBadGateway
			if statusErr.Status == http.StatusNotFound {
				code = http.StatusNotFound
			} else if statusErr.Status == http.StatusTooManyRequests || statusErr.Status == http.StatusForbidden {
				code = http.StatusBadGateway
			}
			writeJSONError(w, code, statusErr.Error())
			return
		}
		writeJSONError(w, http.StatusBadGateway, "查询上游 Release 失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func (a *APIHandler) releaseBaseOverride(host, def string) string {
	if a.gitReleaseAPIOverrides != nil {
		if v, ok := a.gitReleaseAPIOverrides[config.NormalizeHost(host)]; ok && v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	return strings.TrimRight(def, "/")
}

func parseGitReleaseTarget(rawURL, fallbackUpstream, overrideTag string, snap *config.CompiledSnapshot) (gitReleaseTarget, error) {
	trimmed := strings.TrimSpace(rawURL)
	if strings.HasPrefix(trimmed, "git@") {
		if colon := strings.IndexByte(trimmed, ':'); colon > 4 {
			hostPart := strings.TrimPrefix(trimmed[:colon], "git@")
			trimmed = "https://" + hostPart + "/" + strings.TrimPrefix(trimmed[colon+1:], "/")
		}
	}

	if !strings.HasPrefix(trimmed, "https://") && !strings.HasPrefix(trimmed, "http://") {
		base := strings.TrimSpace(fallbackUpstream)
		if base == "" {
			base = "https://github.com"
		}
		if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			base = "https://" + base
		}
		trimmed = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(trimmed, "/")
	}

	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return gitReleaseTarget{}, errors.New("Release URL 格式无效")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return gitReleaseTarget{}, errors.New("仅支持 HTTP/HTTPS 地址")
	}

	host := config.NormalizeHost(u.Host)
	platform, allowed := classifyGitHost(host, snap)
	if !allowed {
		return gitReleaseTarget{}, fmt.Errorf("不支持查询未授权主机 %q 的 Release", host)
	}

	target := gitReleaseTarget{
		Platform: platform,
		Scheme:   u.Scheme,
		Host:     host,
	}

	cleanPath := strings.Trim(u.Path, "/")
	if cleanPath == "" {
		return gitReleaseTarget{}, errors.New("URL 中缺少仓库 owner/repo 路径")
	}

	if platform == "gitlab" {
		if idx := strings.Index(cleanPath, "/-/"); idx != -1 {
			target.Repo = strings.TrimSuffix(cleanPath[:idx], ".git")
			rest := strings.Trim(cleanPath[idx+3:], "/")
			restParts := strings.Split(rest, "/")
			if len(restParts) >= 2 && restParts[0] == "releases" {
				if restParts[1] == "permalink" && len(restParts) >= 3 && restParts[2] == "latest" {
					target.WantsLatest = true
				} else if restParts[1] != "downloads" {
					target.Tag = strings.Join(restParts[1:], "/")
				}
			}
		} else {
			target.Repo = strings.TrimSuffix(cleanPath, ".git")
			target.WantsLatest = true
		}
	} else {
		parts := strings.Split(cleanPath, "/")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return gitReleaseTarget{}, errors.New("仓库路径至少需包含 owner/repo")
		}
		owner := parts[0]
		repo := strings.TrimSuffix(parts[1], ".git")
		target.Repo = owner + "/" + repo

		if len(parts) >= 3 && parts[2] == "releases" {
			if len(parts) == 3 {
				target.WantsLatest = true
			} else if parts[3] == "latest" {
				target.WantsLatest = true
			} else if (parts[3] == "tag" || parts[3] == "expanded_assets" || parts[3] == "download") && len(parts) >= 5 {
				target.Tag = parts[4]
			}
		} else {
			target.WantsLatest = true
		}
	}

	if target.Repo == "" {
		return gitReleaseTarget{}, errors.New("无法从 URL 提取仓库路径")
	}
	if overrideTag != "" {
		target.Tag = overrideTag
		target.WantsLatest = false
	}
	return target, nil
}

func classifyGitHost(host string, snap *config.CompiledSnapshot) (platform string, allowed bool) {
	switch host {
	case "github.com", "www.github.com":
		return "github", true
	case "gitlab.com", "www.gitlab.com", "gitlab.gnome.org", "invent.kde.org", "salsa.debian.org":
		return "gitlab", true
	case "codeberg.org", "www.codeberg.org", "gitea.com", "www.gitea.com", "code.forgejo.org", "forge.fedoraproject.org":
		return "forgejo", true
	case "bitbucket.org", "www.bitbucket.org", "api.bitbucket.org":
		return "bitbucket", true
	}
	if snap != nil {
		for _, d := range snap.Config.Domains {
			if d.Kind != config.KindGitHub || strings.TrimSpace(d.Upstream) == "" {
				continue
			}
			if u, err := url.Parse(d.Upstream); err == nil && config.NormalizeHost(u.Host) == host {
				if strings.Contains(host, "gitlab") {
					return "gitlab", true
				}
				if strings.Contains(host, "bitbucket") {
					return "bitbucket", true
				}
				return "forgejo", true
			}
		}
	}
	return "", false
}

type upstreamHTTPError struct {
	Status  int
	Message string
}

func (e *upstreamHTTPError) Error() string {
	return fmt.Sprintf("上游接口返回 HTTP %d: %s", e.Status, e.Message)
}

func fetchUpstreamJSON(ctx context.Context, client *http.Client, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "hub-proxy-release-inspector/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := http.StatusText(resp.StatusCode)
		var errPayload map[string]any
		if json.Unmarshal(body, &errPayload) == nil {
			if m, ok := errPayload["message"].(string); ok && strings.TrimSpace(m) != "" {
				msg = m
			}
		}
		return &upstreamHTTPError{Status: resp.StatusCode, Message: msg}
	}
	return json.Unmarshal(body, out)
}

type ghReleaseDTO struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	PublishedAt string `json:"published_at"`
	HTMLURL     string `json:"html_url"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
	Assets      []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		DownloadCount      int64  `json:"download_count"`
		BrowserDownloadURL string `json:"browser_download_url"`
		ContentType        string `json:"content_type"`
	} `json:"assets"`
}

func inspectGitHubRelease(ctx context.Context, client *http.Client, baseAPI string, target gitReleaseTarget) (*gitReleaseInspectResult, error) {
	listURL := fmt.Sprintf("%s/repos/%s/releases?per_page=15", baseAPI, target.Repo)
	var list []ghReleaseDTO
	if err := fetchUpstreamJSON(ctx, client, listURL, &list); err != nil {
		return nil, err
	}

	selected, summaries := pickGHRelease(list, target.Tag)
	if selected == nil && target.Tag != "" {
		tagURL := fmt.Sprintf("%s/repos/%s/releases/tags/%s", baseAPI, target.Repo, url.PathEscape(target.Tag))
		var single ghReleaseDTO
		if err := fetchUpstreamJSON(ctx, client, tagURL, &single); err != nil {
			return nil, err
		}
		selected = &single
		summaries = append([]gitReleaseSummary{{
			TagName:     single.TagName,
			Name:        single.Name,
			PublishedAt: single.PublishedAt,
			Prerelease:  single.Prerelease,
		}}, summaries...)
	}

	res := &gitReleaseInspectResult{
		Platform:       "github",
		Repo:           target.Repo,
		Releases:       summaries,
		Assets:         []gitReleaseAsset{},
		SourceArchives: []gitReleaseAsset{},
	}
	if selected == nil {
		return res, nil
	}

	res.TagName = selected.TagName
	res.Name = selected.Name
	res.PublishedAt = selected.PublishedAt
	res.HTMLURL = selected.HTMLURL
	for _, a := range selected.Assets {
		res.Assets = append(res.Assets, gitReleaseAsset{
			Name:          a.Name,
			Size:          a.Size,
			DownloadCount: a.DownloadCount,
			DownloadURL:   a.BrowserDownloadURL,
			ContentType:   a.ContentType,
		})
	}
	if selected.TagName != "" {
		escapedTag := url.PathEscape(selected.TagName)
		res.SourceArchives = []gitReleaseAsset{
			{
				Name:        fmt.Sprintf("Source code (%s.tar.gz)", selected.TagName),
				DownloadURL: fmt.Sprintf("%s://%s/%s/archive/refs/tags/%s.tar.gz", target.Scheme, target.Host, target.Repo, escapedTag),
			},
			{
				Name:        fmt.Sprintf("Source code (%s.zip)", selected.TagName),
				DownloadURL: fmt.Sprintf("%s://%s/%s/archive/refs/tags/%s.zip", target.Scheme, target.Host, target.Repo, escapedTag),
			},
		}
	}
	return res, nil
}

func inspectForgejoRelease(ctx context.Context, client *http.Client, baseAPI string, target gitReleaseTarget) (*gitReleaseInspectResult, error) {
	listURL := fmt.Sprintf("%s/api/v1/repos/%s/releases?limit=15", baseAPI, target.Repo)
	var list []ghReleaseDTO
	if err := fetchUpstreamJSON(ctx, client, listURL, &list); err != nil {
		return nil, err
	}

	selected, summaries := pickGHRelease(list, target.Tag)
	if selected == nil && target.Tag != "" {
		tagURL := fmt.Sprintf("%s/api/v1/repos/%s/releases/tags/%s", baseAPI, target.Repo, url.PathEscape(target.Tag))
		var single ghReleaseDTO
		if err := fetchUpstreamJSON(ctx, client, tagURL, &single); err != nil {
			return nil, err
		}
		selected = &single
		summaries = append([]gitReleaseSummary{{
			TagName:     single.TagName,
			Name:        single.Name,
			PublishedAt: single.PublishedAt,
			Prerelease:  single.Prerelease,
		}}, summaries...)
	}

	res := &gitReleaseInspectResult{
		Platform:       "forgejo",
		Repo:           target.Repo,
		Releases:       summaries,
		Assets:         []gitReleaseAsset{},
		SourceArchives: []gitReleaseAsset{},
	}
	if selected == nil {
		return res, nil
	}

	res.TagName = selected.TagName
	res.Name = selected.Name
	res.PublishedAt = selected.PublishedAt
	res.HTMLURL = selected.HTMLURL
	for _, a := range selected.Assets {
		res.Assets = append(res.Assets, gitReleaseAsset{
			Name:          a.Name,
			Size:          a.Size,
			DownloadCount: a.DownloadCount,
			DownloadURL:   a.BrowserDownloadURL,
			ContentType:   a.ContentType,
		})
	}
	if selected.TagName != "" {
		escapedTag := url.PathEscape(selected.TagName)
		res.SourceArchives = []gitReleaseAsset{
			{
				Name:        fmt.Sprintf("Source code (%s.tar.gz)", selected.TagName),
				DownloadURL: fmt.Sprintf("%s://%s/%s/archive/%s.tar.gz", target.Scheme, target.Host, target.Repo, escapedTag),
			},
			{
				Name:        fmt.Sprintf("Source code (%s.zip)", selected.TagName),
				DownloadURL: fmt.Sprintf("%s://%s/%s/archive/%s.zip", target.Scheme, target.Host, target.Repo, escapedTag),
			},
		}
	}
	return res, nil
}

func pickGHRelease(list []ghReleaseDTO, requestedTag string) (*ghReleaseDTO, []gitReleaseSummary) {
	summaries := make([]gitReleaseSummary, 0, len(list))
	var exact *ghReleaseDTO
	var stable *ghReleaseDTO
	var firstVisible *ghReleaseDTO

	for i := range list {
		item := &list[i]
		if item.Draft {
			continue
		}
		summaries = append(summaries, gitReleaseSummary{
			TagName:     item.TagName,
			Name:        item.Name,
			PublishedAt: item.PublishedAt,
			Prerelease:  item.Prerelease,
		})
		if firstVisible == nil {
			firstVisible = item
		}
		if stable == nil && !item.Prerelease {
			stable = item
		}
		if requestedTag != "" && item.TagName == requestedTag {
			exact = item
		}
	}

	if requestedTag != "" {
		return exact, summaries
	}
	if stable != nil {
		return stable, summaries
	}
	return firstVisible, summaries
}

type glReleaseDTO struct {
	TagName    string `json:"tag_name"`
	Name       string `json:"name"`
	ReleasedAt string `json:"released_at"`
	Links      struct {
		Self string `json:"self"`
	} `json:"_links"`
	Assets struct {
		Sources []struct {
			Format string `json:"format"`
			URL    string `json:"url"`
		} `json:"sources"`
		Links []struct {
			Name           string `json:"name"`
			URL            string `json:"url"`
			DirectAssetURL string `json:"direct_asset_url"`
		} `json:"links"`
	} `json:"assets"`
}

func inspectGitLabRelease(ctx context.Context, client *http.Client, baseAPI string, target gitReleaseTarget) (*gitReleaseInspectResult, error) {
	encodedProject := url.PathEscape(target.Repo)
	listURL := fmt.Sprintf("%s/api/v4/projects/%s/releases?per_page=15", baseAPI, encodedProject)
	var list []glReleaseDTO
	if err := fetchUpstreamJSON(ctx, client, listURL, &list); err != nil {
		return nil, err
	}

	summaries := make([]gitReleaseSummary, 0, len(list))
	var selected *glReleaseDTO
	for i := range list {
		item := &list[i]
		summaries = append(summaries, gitReleaseSummary{
			TagName:     item.TagName,
			Name:        item.Name,
			PublishedAt: item.ReleasedAt,
		})
		if target.Tag != "" && item.TagName == target.Tag {
			selected = item
		} else if target.Tag == "" && selected == nil {
			selected = item
		}
	}

	if selected == nil && target.Tag != "" {
		tagURL := fmt.Sprintf("%s/api/v4/projects/%s/releases/%s", baseAPI, encodedProject, url.PathEscape(target.Tag))
		var single glReleaseDTO
		if err := fetchUpstreamJSON(ctx, client, tagURL, &single); err != nil {
			return nil, err
		}
		selected = &single
		summaries = append([]gitReleaseSummary{{
			TagName:     single.TagName,
			Name:        single.Name,
			PublishedAt: single.ReleasedAt,
		}}, summaries...)
	}

	res := &gitReleaseInspectResult{
		Platform:       "gitlab",
		Repo:           target.Repo,
		Releases:       summaries,
		Assets:         []gitReleaseAsset{},
		SourceArchives: []gitReleaseAsset{},
	}
	if selected == nil {
		return res, nil
	}

	res.TagName = selected.TagName
	res.Name = selected.Name
	res.PublishedAt = selected.ReleasedAt
	res.HTMLURL = selected.Links.Self
	for _, l := range selected.Assets.Links {
		dl := strings.TrimSpace(l.DirectAssetURL)
		if dl == "" {
			dl = strings.TrimSpace(l.URL)
		}
		if dl == "" {
			continue
		}
		res.Assets = append(res.Assets, gitReleaseAsset{
			Name:        l.Name,
			DownloadURL: dl,
		})
	}
	for _, s := range selected.Assets.Sources {
		if strings.TrimSpace(s.URL) == "" {
			continue
		}
		res.SourceArchives = append(res.SourceArchives, gitReleaseAsset{
			Name:        fmt.Sprintf("Source code (%s.%s)", selected.TagName, s.Format),
			DownloadURL: s.URL,
		})
	}
	return res, nil
}

type bbDownloadsResponseDTO struct {
	Values []struct {
		Name      string `json:"name"`
		Size      int64  `json:"size"`
		CreatedOn string `json:"created_on"`
		Downloads int64  `json:"downloads"`
		Links     struct {
			Self struct {
				Href string `json:"href"`
			} `json:"self"`
		} `json:"links"`
	} `json:"values"`
}

type bbTagsResponseDTO struct {
	Values []struct {
		Name   string `json:"name"`
		Target struct {
			Date string `json:"date"`
		} `json:"target"`
	} `json:"values"`
}

func inspectBitbucketDownloads(ctx context.Context, client *http.Client, baseAPI string, target gitReleaseTarget) (*gitReleaseInspectResult, error) {
	downloadsURL := fmt.Sprintf("%s/2.0/repositories/%s/downloads?pagelen=20", baseAPI, target.Repo)
	var dlResp bbDownloadsResponseDTO
	if err := fetchUpstreamJSON(ctx, client, downloadsURL, &dlResp); err != nil {
		return nil, err
	}

	var tagsResp bbTagsResponseDTO
	tagsURL := fmt.Sprintf("%s/2.0/repositories/%s/refs/tags?pagelen=10", baseAPI, target.Repo)
	_ = fetchUpstreamJSON(ctx, client, tagsURL, &tagsResp)

	summaries := make([]gitReleaseSummary, 0, len(tagsResp.Values))
	selectedTag := target.Tag
	selectedDate := ""
	for _, t := range tagsResp.Values {
		summaries = append(summaries, gitReleaseSummary{
			TagName:     t.Name,
			Name:        t.Name,
			PublishedAt: t.Target.Date,
		})
		if selectedTag == "" {
			selectedTag = t.Name
			selectedDate = t.Target.Date
		} else if t.Name == selectedTag {
			selectedDate = t.Target.Date
		}
	}

	res := &gitReleaseInspectResult{
		Platform:       "bitbucket",
		Repo:           target.Repo,
		TagName:        selectedTag,
		Name:           selectedTag,
		PublishedAt:    selectedDate,
		HTMLURL:        fmt.Sprintf("%s://%s/%s/downloads", target.Scheme, target.Host, target.Repo),
		Releases:       summaries,
		Assets:         make([]gitReleaseAsset, 0, len(dlResp.Values)),
		SourceArchives: []gitReleaseAsset{},
	}

	for _, item := range dlResp.Values {
		if strings.TrimSpace(item.Name) == "" {
			continue
		}
		dlURL := strings.TrimSpace(item.Links.Self.Href)
		if dlURL == "" {
			dlURL = fmt.Sprintf("%s://%s/%s/downloads/%s", target.Scheme, target.Host, target.Repo, url.PathEscape(item.Name))
		}
		res.Assets = append(res.Assets, gitReleaseAsset{
			Name:          item.Name,
			Size:          item.Size,
			DownloadCount: item.Downloads,
			DownloadURL:   dlURL,
		})
	}

	archiveRef := selectedTag
	if archiveRef == "" {
		archiveRef = "HEAD"
	}
	escapedRef := url.PathEscape(archiveRef)
	res.SourceArchives = []gitReleaseAsset{
		{
			Name:        fmt.Sprintf("Source code (%s.tar.gz)", archiveRef),
			DownloadURL: fmt.Sprintf("%s://%s/%s/get/%s.tar.gz", target.Scheme, target.Host, target.Repo, escapedRef),
		},
		{
			Name:        fmt.Sprintf("Source code (%s.zip)", archiveRef),
			DownloadURL: fmt.Sprintf("%s://%s/%s/get/%s.zip", target.Scheme, target.Host, target.Repo, escapedRef),
		},
	}
	return res, nil
}
