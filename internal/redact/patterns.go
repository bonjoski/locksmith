package redact

import (
	"regexp"

	kitredact "github.com/bonjoski/kit/redact"
)

// SecretPattern defines a regex pattern paired with an identification label.
type SecretPattern = kitredact.SecretPattern

var (
	dbURIPattern       = regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s]+:([^@\s]+)@[^\s"']+\b`)
	unquotedKeyPattern = regexp.MustCompile(`(?i)\b(?:[a-z0-9_.-]*[_.-])?(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token|credential)\s*[:=]\s*([^\s"'` + "`" + `,;)}\]]{8,})`)
)

// BuiltinPatterns provides curated high-fidelity detection rules for credentials via github.com/bonjoski/kit/redact,
// restoring full [^@\s]+ password coverage on Database Connection URIs and strict delimiter stopping on Unquoted Key Assignment.
var BuiltinPatterns = buildBuiltinPatterns()

func buildBuiltinPatterns() []SecretPattern {
	patterns := kitredact.DefaultPatterns()
	for i := range patterns {
		switch patterns[i].Name {
		case "Database Connection URI":
			patterns[i].Regex = dbURIPattern
		case "Unquoted Key Assignment":
			patterns[i].Regex = unquotedKeyPattern
			patterns[i].MinLen = 0
		}
	}
	return patterns
}
