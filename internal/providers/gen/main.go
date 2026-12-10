// Command gen builds catalog.json from the DNS provider metadata (.toml files)
// shipped with the lego module, so the UI can show each provider's settings.
//
// Usage (from internal/providers): go run ./gen
package main

import (
	"encoding/json"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

type tomlDoc struct {
	Name          string
	Code          string
	URL           string
	Description   string
	Configuration struct {
		Credentials map[string]string
		Additional  map[string]string
	}
}

type Field struct {
	Key         string `json:"key"`
	Description string `json:"description"`
}

type Provider struct {
	Code        string  `json:"code"`
	Name        string  `json:"name"`
	URL         string  `json:"url,omitempty"`
	Credentials []Field `json:"credentials"`
	Additional  []Field `json:"additional"`
}

func fields(m map[string]string) []Field {
	out := make([]Field, 0, len(m))
	for k, v := range m {
		out = append(out, Field{Key: k, Description: strings.TrimSpace(v)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func main() {
	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/go-acme/lego/v4").Output()
	if err != nil {
		log.Fatal(err)
	}
	root := filepath.Join(strings.TrimSpace(string(dir)), "providers", "dns")
	files, err := filepath.Glob(filepath.Join(root, "*", "*.toml"))
	if err != nil {
		log.Fatal(err)
	}
	var out []Provider
	for _, f := range files {
		var d tomlDoc
		if _, err := toml.DecodeFile(f, &d); err != nil {
			log.Fatalf("%s: %v", f, err)
		}
		if d.Code == "" || d.Code == "manual" || d.Code == "exec" {
			continue // interactive or not useful as a managed provider
		}
		out = append(out, Provider{
			Code: d.Code, Name: d.Name, URL: d.URL,
			Credentials: fields(d.Configuration.Credentials),
			Additional:  fields(d.Configuration.Additional),
		})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	b, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile("catalog.json", b, 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %d providers", len(out))
}
