package checks

type Level string

const (
	LevelOK   Level = "OK"
	LevelWarn Level = "WARN"
	LevelCrit Level = "CRIT"
)

type Finding struct {
	Level   Level             `json:"level"`
	Check   string            `json:"check"`
	Message string            `json:"message"`
	Details map[string]string `json:"details,omitempty"`
}
