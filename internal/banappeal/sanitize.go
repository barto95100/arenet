// Arenet - Homelab-friendly reverse proxy with integrated security
// Copyright (C) 2026  The Arenet Authors
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see https://www.gnu.org/licenses/.

package banappeal

import (
	"regexp"
	"strings"

	"github.com/microcosm-cc/bluemonday"
)

// banAppealSanitizer is the DEDICATED bluemonday policy for the operator's
// custom ban-appeal form template (#403 D1). It is intentionally NOT an
// extension of caddymgr's errorPageSanitizer: that package imports this one
// (manager.go), so importing it back would be a cycle — and a dedicated policy
// means widening the form surface here can never accidentally weaken error
// pages.
//
// Base = a styled HTML document (same shape as errorPageSanitizer: UGCPolicy +
// styling + <style>/document elements + AllowUnsafe so inline CSS survives),
// PLUS the form elements the appeal page needs, each attribute allow-list kept
// tight. The template is admin-authored but served on the PUBLIC surface
// reachable by a banned IP, so this sanitizer is the defense against an
// operator pasting an XSS payload that would run in a visitor's browser:
// <script>, <iframe>, <object>, <embed> and every on* handler are never
// allow-listed and are therefore stripped. A javascript: URL in action/href is
// rejected by bluemonday's default URL-scheme policy (we never widen it).
var banAppealSanitizer = func() *bluemonday.Policy {
	p := bluemonday.UGCPolicy()
	p.AllowStyling()
	p.AllowElements("style", "head", "html", "body", "meta", "title", "link")
	p.AllowAttrs("rel", "href", "media", "type", "crossorigin").OnElements("link")
	p.AllowAttrs("name", "content", "charset", "http-equiv").OnElements("meta")
	p.AllowAttrs("lang").OnElements("html")

	// Form surface, scoped. method/input-type/button-type are value-restricted
	// so a hostile type="file" or method="dialog" drops the attribute.
	p.AllowAttrs("method").Matching(regexp.MustCompile(`(?i)^(post|get)$`)).OnElements("form")
	p.AllowAttrs("action", "accept-charset").OnElements("form")
	p.AllowAttrs("type").Matching(regexp.MustCompile(`(?i)^(text|hidden|submit)$`)).OnElements("input")
	p.AllowAttrs("name", "value", "id", "required", "inputmode", "autocomplete", "maxlength", "placeholder").OnElements("input")
	p.AllowAttrs("name", "id", "rows", "maxlength", "placeholder").OnElements("textarea")
	p.AllowAttrs("type").Matching(regexp.MustCompile(`(?i)^(submit|button)$`)).OnElements("button")
	p.AllowAttrs("for").OnElements("label")
	p.AllowElements("form", "input", "textarea", "button", "label")

	p.AllowUnsafe(true)
	return p
}()

// sanitizeFormHTML runs the operator template through the dedicated policy and
// re-prepends the <!doctype html> that bluemonday drops when the operator
// intended a full document (mirror of caddymgr.postSanitize).
func sanitizeFormHTML(body string) string {
	out := banAppealSanitizer.Sanitize(body)
	trimmed := strings.TrimLeft(out, " \t\n\r")
	if strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		return "<!doctype html>\n" + out
	}
	return out
}
