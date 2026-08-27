package main

import (
	"fmt"
	"net/http"
)

func main() {

	mux := http.NewServeMux()

	mux.HandleFunc("/interactions", interactionHandler)

	fmt.Println("guardrails server running on :8080")

	err := http.ListenAndServe(":8080", mux)

	if err != nil {
		fmt.Println("server err", err)
	}
}