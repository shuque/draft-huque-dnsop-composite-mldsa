// Command verify independently checks the composite DNSSEC test vectors.
package main

import (
	"encoding/json"
	"fmt"
	"os"
)

func main() {
	path := "../vectors/vectors.json"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var doc Document
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", path, err)
		os.Exit(1)
	}
	results := Check(doc)
	for _, r := range results {
		fmt.Println(r)
	}
	code := Exit(results, doc)
	if code != 0 && len(results) == 0 {
		fmt.Fprintln(os.Stderr, "FAIL: no vectors")
	}
	os.Exit(code)
}
