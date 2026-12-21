package sampler

const (
	StateDisabled    = "disabled"
	StateNotSelected = "not_selected"
	StateQueued      = "queued"
)

type Source interface {
	Active() bool
	Wants(action, wouldAction, origin string) (string, bool)
	Offer(c Candidate, trigger string) bool
}

func Select(src Source, eligible bool, action, wouldAction, origin string) (string, string) {
	if src == nil || !src.Active() {
		return "", StateDisabled
	}
	if !eligible {
		return "", StateNotSelected
	}
	trigger, ok := src.Wants(action, wouldAction, origin)
	if !ok {
		return "", StateNotSelected
	}
	return trigger, StateNotSelected
}

func Queue(src Source, c Candidate, trigger string) string {
	if src != nil && trigger != "" && src.Offer(c, trigger) {
		return StateQueued
	}
	return StateNotSelected
}
