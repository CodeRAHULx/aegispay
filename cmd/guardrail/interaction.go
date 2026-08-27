package main

import "errors"

type AgentInteraction struct {
	AgentID string `json:"agent_id"`
	Input   string `json:"input"`
	Output  string `json:"output"`
}

func (i AgentInteraction) Validate() error {

	if i.AgentID == "" {
		return errors.New("agent_id is required")
	}

	if i.Input == "" {
		return errors.New("input is required")
	}

	if i.Output == "" {
		return errors.New("output is required")
	}

	return nil
}