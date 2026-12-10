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

// builtinStrings is the catalogue of every visible string of the built-in
// pages (form, confirmation, neutral, and the operator resolve pages) in one
// language (#422). A struct, not a map, so a missing string is a missing field
// the compiler rejects; TestG_catalog_parity additionally asserts no field is
// left empty in either language. A custom FormHTML/ConfirmHTML is NOT localized
// here — the operator owns its wording.
//
// Fields carrying `%d`/`%s`/HTML are format templates consumed by fmt.Sprintf
// at the call site; dynamic values (verb, IP) are HTML-escaped there.
type builtinStrings struct {
	htmlLang string // value of <html lang="...">

	// Form page.
	formTitle             string
	formIntro             string
	formLabelMessage      string
	formPlaceholder       string
	formLabelVerification string // "... %d + %d ..."
	formButton            string

	// Confirmation page.
	confirmTitle      string
	confirmDefaultMsg string

	// Neutral messages (shared by the form and resolve handlers).
	svcUnavailable          string
	methodNotAllowed        string
	tooManyRequests         string
	submissionUnprocessable string
	requestUnprocessable    string
	messageControlChars     string
	saveFailed              string

	// Inline reject notes (error_message).
	captchaExpired string
	captchaInvalid string
	captchaWrong   string
	messageEmpty   string

	// Resolve neutral messages.
	linkInvalidOrExpired  string
	linkInvalid           string
	appealGone            string
	appealAlreadyHandled  string
	resolveUpdateFailed   string
	approveUnbanIncomplete string

	// Resolve confirmation page.
	resolveConfirmTitle  string
	resolveConfirmBody   string // "... <strong>%s</strong> ... <code>%s</code> ..."
	verbApprove          string
	verbReject           string
	resolveConfirmButton string // "Confirm: %s"

	// Resolve result page.
	resolveResultTitleDecision string
	resolveResultTitleApproved string
	resolveResultTitleRejected string
	resolveResultApprovedBody  string // "... <code>%s</code> ... (%d ...)"
	resolveResultRejectedBody  string // "... <code>%s</code> ..."
}

// enStrings are the English strings. They are byte-for-byte the literals the
// built-in pages shipped with through v2.92.0, so language "en" (the default)
// renders byte-identically — the golden tests prove it.
var enStrings = builtinStrings{
	htmlLang: "en",

	formTitle:             "Appeal a restriction",
	formIntro:             "If you believe access was restricted in error, you may submit a short\n       message for review. Your network address is recorded automatically.",
	formLabelMessage:      "Your message",
	formPlaceholder:       "Explain briefly why you believe this was a mistake.",
	formLabelVerification: "Verification: what is %d + %d?",
	formButton:            "Submit appeal",

	confirmTitle:      "Appeal received",
	confirmDefaultMsg: "Your appeal has been recorded and will be reviewed. You may close this page.",

	svcUnavailable:          "The appeal service is temporarily unavailable.",
	methodNotAllowed:        "Method not allowed.",
	tooManyRequests:         "Too many requests. Please wait a few minutes and try again.",
	submissionUnprocessable: "Your submission could not be processed.",
	requestUnprocessable:    "Your request could not be processed.",
	messageControlChars:     "Your message contained characters that are not allowed. Please use plain text.",
	saveFailed:              "Your appeal could not be saved. Please try again later.",

	captchaExpired: "The verification expired or was invalid. Please try again.",
	captchaInvalid: "The verification was invalid. Please try again.",
	captchaWrong:   "The verification answer was incorrect. Please try again.",
	messageEmpty:   "Please enter a message.",

	linkInvalidOrExpired:   "This link is invalid or has expired.",
	linkInvalid:            "This link is invalid.",
	appealGone:             "This appeal no longer exists.",
	appealAlreadyHandled:   "This appeal has already been handled.",
	resolveUpdateFailed:    "The appeal could not be updated. Please try again later.",
	approveUnbanIncomplete: "The appeal was approved, but lifting the restriction did not complete (the enforcement backend did not respond). Retry from the admin UI.",

	resolveConfirmTitle:  "Confirm appeal decision",
	resolveConfirmBody:   "You are about to <strong>%s</strong> the appeal from <code>%s</code>.",
	verbApprove:          "approve",
	verbReject:           "reject",
	resolveConfirmButton: "Confirm: %s",

	resolveResultTitleDecision: "Appeal decision",
	resolveResultTitleApproved: "Appeal approved",
	resolveResultTitleRejected: "Appeal rejected",
	resolveResultApprovedBody:  "The restriction on <code>%s</code> has been lifted (%d active decision(s) removed).",
	resolveResultRejectedBody:  "The appeal from <code>%s</code> has been rejected. No change was made to the restriction.",
}

// frStrings are the French strings (#422).
var frStrings = builtinStrings{
	htmlLang: "fr",

	formTitle:             "Contester une restriction",
	formIntro:             "Si vous pensez que l'accès a été restreint par erreur, vous pouvez\n       soumettre un court message pour examen. Votre adresse réseau est enregistrée automatiquement.",
	formLabelMessage:      "Votre message",
	formPlaceholder:       "Expliquez brièvement pourquoi vous pensez qu'il s'agit d'une erreur.",
	formLabelVerification: "Vérification : combien font %d + %d ?",
	formButton:            "Envoyer la contestation",

	confirmTitle:      "Contestation reçue",
	confirmDefaultMsg: "Votre contestation a été enregistrée et sera examinée. Vous pouvez fermer cette page.",

	svcUnavailable:          "Le service de contestation est temporairement indisponible.",
	methodNotAllowed:        "Méthode non autorisée.",
	tooManyRequests:         "Trop de requêtes. Merci de patienter quelques minutes puis de réessayer.",
	submissionUnprocessable: "Votre envoi n'a pas pu être traité.",
	requestUnprocessable:    "Votre requête n'a pas pu être traitée.",
	messageControlChars:     "Votre message contenait des caractères non autorisés. Merci d'utiliser du texte brut.",
	saveFailed:              "Votre contestation n'a pas pu être enregistrée. Merci de réessayer plus tard.",

	captchaExpired: "La vérification a expiré ou n'était pas valide. Merci de réessayer.",
	captchaInvalid: "La vérification n'était pas valide. Merci de réessayer.",
	captchaWrong:   "La réponse de vérification est incorrecte. Merci de réessayer.",
	messageEmpty:   "Merci de saisir un message.",

	linkInvalidOrExpired:   "Ce lien est invalide ou a expiré.",
	linkInvalid:            "Ce lien est invalide.",
	appealGone:             "Cette contestation n'existe plus.",
	appealAlreadyHandled:   "Cette contestation a déjà été traitée.",
	resolveUpdateFailed:    "La contestation n'a pas pu être mise à jour. Merci de réessayer plus tard.",
	approveUnbanIncomplete: "La contestation a été approuvée, mais la levée de la restriction n'a pas abouti (le backend d'application n'a pas répondu). Réessayez depuis l'interface d'administration.",

	resolveConfirmTitle:  "Confirmer la décision",
	resolveConfirmBody:   "Vous êtes sur le point d'<strong>%s</strong> l'appel de <code>%s</code>.",
	verbApprove:          "approuver",
	verbReject:           "rejeter",
	resolveConfirmButton: "Confirmer : %s",

	resolveResultTitleDecision: "Décision de contestation",
	resolveResultTitleApproved: "Contestation approuvée",
	resolveResultTitleRejected: "Contestation rejetée",
	resolveResultApprovedBody:  "La restriction sur <code>%s</code> a été levée (%d décision(s) active(s) supprimée(s)).",
	resolveResultRejectedBody:  "L'appel de <code>%s</code> a été rejeté. Aucune modification n'a été apportée à la restriction.",
}

// normalizeLang maps a stored language code to a supported catalogue key,
// defaulting to English for "" or any unknown value (defence-in-depth behind
// the storage/API enum validation).
func normalizeLang(language string) string {
	if language == "fr" {
		return "fr"
	}
	return "en"
}

// catalog returns the string catalogue for the given language code.
func catalog(language string) builtinStrings {
	if normalizeLang(language) == "fr" {
		return frStrings
	}
	return enStrings
}
