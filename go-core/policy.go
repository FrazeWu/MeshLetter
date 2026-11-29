package main

type friendRule struct {
	State   string `json:"state"`
	SinceMS int64  `json:"since_ms"`
}

func validRule(s string) bool { return s == "blocked" || s == "reopened" }
