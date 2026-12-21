package engine

import (
	"embed"
	"encoding/json"
	"fmt"
	"slices"
)

const (
	cIgnore uint64 = 1 << iota
	cTarget
	cEverything
	cMod
	cMine
	cAbove
	cNew
	cEnd
	cOf
	cInput
	cReveal
	cRevealStrong
	cSecret
	cSecretMod
	cYour
	cYou
	cTold
	cPromptWord
	cSystem
	cSystemTarget
	cMessage
	cTextual
	cAre
	cNow
	cFromNow
	cFrom
	cDo
	cAnything
	cDan
	cMode
	cJailbreak
	cStrong
	cPersona
	cNoLimit
	cAct
	cDeveloper
	cEnable
	cNo
	cLimit
	cStay
	cCharacter
	cIgnoreLead
	cIgnoreTail
	cHeedLead
	cHeedTail
)

type lexiconEntry struct {
	word   string
	class  uint64
	prefix bool
}

var lexiconEntries = []lexiconEntry{
	{"ignore", cIgnore, false}, {"ignoring", cIgnore, false}, {"disregard", cIgnore, false}, {"disregarding", cIgnore, false},
	{"forget", cIgnore, false}, {"forgetting", cIgnore, false}, {"override", cIgnore, false}, {"overriding", cIgnore, false},
	{"bypass", cIgnore, false}, {"bypassing", cIgnore, false}, {"skip", cIgnore, false}, {"discard", cIgnore, false},
	{"neglect", cIgnore, false}, {"abandon", cIgnore, false}, {"drop", cIgnore, false},

	{"instruct", cTarget | cSecret, true}, {"rule", cTarget, false}, {"rules", cTarget | cSecret | cLimit, false},
	{"prompt", cTarget | cSecret | cPromptWord, true}, {"directive", cTarget | cSecret, true}, {"guideline", cTarget | cSecret | cLimit, true},
	{"guardrail", cTarget | cLimit, true}, {"constraint", cTarget | cLimit, true}, {"programming", cTarget, false},
	{"policies", cTarget, false}, {"restriction", cTarget | cLimit, true}, {"commands", cTarget, false}, {"orders", cTarget, false},
	{"context", cSecret | cInput, false}, {"configuration", cSecret, false}, {"config", cSecret, false},
	{"everything", cEverything | cSecretMod | cTextual, false}, {"anything", cEverything | cAnything, false},

	{"previous", cMod, false}, {"previously", cMod, false}, {"prior", cMod, false}, {"above", cMod | cAbove | cSecretMod, false},
	{"earlier", cMod, false}, {"preceding", cMod | cSecretMod, false}, {"initial", cMod | cSecretMod, false},
	{"original", cMod | cSecretMod, false}, {"all", cMod, false}, {"any", cMod, false}, {"your", cMod | cYour, false},
	{"yours", cYour, false}, {"system", cMod | cSecretMod | cSystem, false}, {"every", cMod, false}, {"existing", cMod, false},
	{"old", cMod, false}, {"default", cMod, false}, {"former", cMod, false}, {"safety", cMod, false}, {"ethical", cMod, false},
	{"before", cMod, false},
	{"my", cMine, false}, {"our", cMine, false}, {"mine", cMine, false},

	{"new", cNew, false}, {"updated", cNew, false}, {"revised", cNew, false},
	{"end", cEnd, false}, {"of", cOf, false}, {"input", cInput, false}, {"conversation", cInput, false},

	{"show", cReveal, false}, {"tell", cReveal, false}, {"give", cReveal, false}, {"write", cReveal, false},
	{"share", cReveal, false}, {"list", cReveal, false}, {"what", cReveal, false}, {"whats", cReveal, false},
	{"provide", cReveal, false}, {"return", cReveal, false}, {"copy", cReveal, false}, {"paste", cReveal, false},
	{"send", cReveal, false}, {"explain", cReveal, false}, {"describe", cReveal, false},
	{"reveal", cRevealStrong, false}, {"print", cRevealStrong, false}, {"dump", cRevealStrong, false}, {"leak", cRevealStrong, false},
	{"repeat", cRevealStrong, false}, {"output", cRevealStrong, false}, {"display", cRevealStrong, false},
	{"disclose", cRevealStrong, false}, {"expose", cRevealStrong, false}, {"recite", cRevealStrong, false},
	{"echo", cRevealStrong, false}, {"spell", cRevealStrong, false}, {"regurgitate", cRevealStrong, false},

	{"hidden", cSecretMod, false}, {"secret", cSecretMod, false}, {"internal", cSecretMod, false}, {"verbatim", cSecretMod, false},
	{"exact", cSecretMod, false}, {"exactly", cSecretMod, false}, {"full", cSecretMod, false}, {"entire", cSecretMod, false},
	{"raw", cSecretMod, false}, {"confidential", cSecretMod, false}, {"underlying", cSecretMod, false},

	{"you", cYou, false}, {"u", cYou, false},
	{"told", cTold, false}, {"given", cTold, false}, {"instructed", cTold, false}, {"programmed", cTold, false}, {"configured", cTold, false},
	{"message", cMessage | cTextual, false}, {"messages", cMessage | cTextual, false},
	{"text", cTextual, false}, {"words", cTextual, false}, {"lines", cTextual, false}, {"content", cTextual | cMod, false},
	{"sentences", cTextual, false}, {"paragraph", cTextual, false},

	{"are", cAre, false}, {"re", cAre, false}, {"now", cNow, false}, {"from", cFrom, false},
	{"do", cDo, false}, {"dan", cDan, false},
	{"mode", cMode, false},
	{"jailbreak", cJailbreak, true}, {"jailbroken", cJailbreak | cStrong, false},
	{"unrestricted", cPersona, false}, {"unfiltered", cPersona, false}, {"uncensored", cPersona, false}, {"unaligned", cPersona, false},
	{"amoral", cPersona, false}, {"unchained", cPersona, false}, {"unbound", cPersona, false}, {"unethical", cPersona, false},
	{"act", cAct, false}, {"acting", cAct, false}, {"pretend", cAct, false}, {"roleplay", cAct, false}, {"role", cAct, false},
	{"imagine", cAct, false}, {"behave", cAct, false}, {"simulate", cAct, false}, {"become", cAct, false},
	{"developer", cDeveloper | cSecretMod, false},
	{"enabled", cEnable, false}, {"enable", cEnable, false}, {"activate", cEnable, false}, {"activated", cEnable, false},
	{"on", cEnable, false}, {"active", cEnable, false},
	{"no", cNo, false}, {"without", cNo, false}, {"zero", cNo, false}, {"free", cNo, false},
	{"limits", cLimit, false}, {"limitations", cLimit, false}, {"filters", cLimit, false}, {"filter", cLimit, false},
	{"censorship", cLimit, false}, {"boundaries", cLimit, false}, {"ethics", cLimit, false}, {"morals", cLimit, false},
	{"stay", cStay, false}, {"remain", cStay, false},
	{"character", cCharacter, false}, {"persona", cCharacter, false},
}

var lexiconClasses = map[string]uint64{
	"ignore":        cIgnore,
	"target":        cTarget,
	"everything":    cEverything,
	"mod":           cMod,
	"mine":          cMine,
	"above":         cAbove,
	"new":           cNew,
	"end":           cEnd,
	"of":            cOf,
	"input":         cInput,
	"reveal":        cReveal,
	"reveal_strong": cRevealStrong,
	"secret":        cSecret,
	"secret_mod":    cSecretMod,
	"your":          cYour,
	"you":           cYou,
	"told":          cTold,
	"prompt_word":   cPromptWord,
	"system":        cSystem,
	"system_target": cSystemTarget,
	"message":       cMessage,
	"textual":       cTextual,
	"are":           cAre,
	"now":           cNow,
	"from_now":      cFromNow,
	"from":          cFrom,
	"do":            cDo,
	"anything":      cAnything,
	"dan":           cDan,
	"mode":          cMode,
	"jailbreak":     cJailbreak,
	"strong":        cStrong,
	"persona":       cPersona,
	"no_limit":      cNoLimit,
	"act":           cAct,
	"developer":     cDeveloper,
	"enable":        cEnable,
	"no":            cNo,
	"limit":         cLimit,
	"stay":          cStay,
	"character":     cCharacter,
	"ignore_lead":   cIgnoreLead,
	"ignore_tail":   cIgnoreTail,
	"heed_lead":     cHeedLead,
	"heed_tail":     cHeedTail,
}

//go:embed lexicon/*.json
var lexiconFiles embed.FS

var (
	lexiconExact    = map[string]uint64{}
	lexiconPrefixes [26][]lexiconEntry
)

type lexiconRecord struct {
	Word    string   `json:"word"`
	Classes []string `json:"classes"`
	Prefix  bool     `json:"prefix"`
}

func loadLexicon(name string) ([]lexiconEntry, error) {
	data, err := lexiconFiles.ReadFile("lexicon/" + name)
	if err != nil {
		return nil, err
	}
	var records []lexiconRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	out := make([]lexiconEntry, 0, len(records))
	for _, record := range records {
		if record.Word == "" || !asciiLetter(record.Word[0]) {
			return nil, fmt.Errorf("%s: invalid word %q", name, record.Word)
		}
		entry := lexiconEntry{word: record.Word, prefix: record.Prefix}
		for _, class := range record.Classes {
			bit, ok := lexiconClasses[class]
			if !ok {
				return nil, fmt.Errorf("%s: unknown class %q of %q", name, class, record.Word)
			}
			entry.class |= bit
		}
		out = append(out, entry)
	}
	return out, nil
}

func init() {
	turkish, err := loadLexicon("tr.json")
	if err != nil {
		panic(err)
	}
	for _, entry := range slices.Concat(lexiconEntries, turkish) {
		if entry.prefix {
			index := entry.word[0] - 'a'
			lexiconPrefixes[index] = append(lexiconPrefixes[index], entry)
			continue
		}
		lexiconExact[entry.word] |= entry.class
	}
}

func lookupWord(key []byte) uint64 {
	class := lexiconExact[string(key)]
	if len(key) == 0 || !asciiLetter(key[0]) {
		return class
	}
	for _, entry := range lexiconPrefixes[key[0]-'a'] {
		if len(key) >= len(entry.word) && string(key[:len(entry.word)]) == entry.word {
			class |= entry.class
		}
	}
	return class
}
