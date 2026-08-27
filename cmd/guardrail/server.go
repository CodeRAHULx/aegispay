package main

import(
	"encoding/json"
	"fmt"
"net/http"
)

func interactionHandler(w http.ResponseWriter, r *http.Request) {

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var interaction AgentInteraction

	err := json.NewDecoder(r.Body).Decode(&interaction)

	if err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	err = interaction.Validate()

	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	fmt.Println("Agent:", interaction.AgentID)
	fmt.Println("Input:", interaction.Input)
	fmt.Println("Output:", interaction.Output)

	fmt.Fprintln(w, "interaction received")
}