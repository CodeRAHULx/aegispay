package main

type DriftDetector interface {
    Detect(interaction AgentInteraction) float64
}

type SimpleDetector struct {
}

func (d SimpleDetector) Detect(interaction AgentInteraction) float64 {
    return 0.0
}