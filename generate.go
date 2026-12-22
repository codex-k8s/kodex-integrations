// Command generate compiles external API definitions with the local Kodex catalog validator.
// Команда generate компилирует внешние описания API штатным валидатором каталога Kodex.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/codex-k8s/kodex/libs/go/integrationpackage"
)

// main runs from the Kodex module with an explicit destination and never reads credentials.
// main запускается из модуля Kodex с явным каталогом назначения без чтения ключей.
func main() {
	if len(os.Args) != 2 {
		panic("expected integration source root")
	}
	for _, p := range []struct{ name, health, operation, risk, approval, description string }{
		{"searxng", "searxngConfig", "searxngSearch", "READ", "NONE", "Поиск в открытых источниках с указанием языка и поисковых систем."},
		{"crawl4ai", "crawlHealth", "crawlMarkdown", "WRITE", "HUMAN_EACH_EFFECT", "Получение страницы в Markdown через защищённое подключение Crawl4AI."},
	} {
		dir := filepath.Join(os.Args[1], p.name)
		source, err := os.ReadFile(filepath.Join(dir, "openapi.yaml"))
		if err != nil {
			panic(err)
		}
		options := integrationpackage.OpenAPIImportOptions{
			Version: "1.0.0", HealthOperationID: p.health, Description: p.description,
			Choices: []integrationpackage.OpenAPIImportChoice{{OperationID: p.health, Risk: "READ", ApprovalPolicy: "NONE"}, {OperationID: p.operation, Risk: p.risk, ApprovalPolicy: p.approval}}}
		if p.name == "crawl4ai" {
			options.Version = "1.2.0"
			options.Choices = append(options.Choices, integrationpackage.OpenAPIImportChoice{OperationID: "crawlRead", Risk: "READ", ApprovalPolicy: "NONE"})
		}
		pkg, err := integrationpackage.DraftOpenAPIPackage(context.Background(), source, options)
		if err != nil {
			panic(fmt.Errorf("%s: %w", p.name, err))
		}
		pkg.Metadata.Origin = integrationpackage.OriginGit
		data, err := json.MarshalIndent(pkg, "", "  ")
		if err != nil {
			panic(err)
		}
		registry, err := integrationpackage.LoadShipped()
		if err != nil {
			panic(err)
		}
		validated, canonical, err := integrationpackage.NormalizeManagedRevision(data, integrationpackage.OriginGit, registry)
		if err != nil {
			panic(err)
		}
		normalized, err := json.Marshal(pkg)
		if err != nil || !bytes.Equal(normalized, canonical) || len(validated.Spec.Capabilities) != len(options.Choices) {
			panic("noncanonical integration")
		}
		for _, capability := range validated.Spec.Capabilities {
			if capability.OpenAPI.OperationID == p.health {
				continue
			}
			good, bad := `{"query":{"q":"публичный пример","language":"ru-RU","format":"json"}}`, `{"query":{"q":"пример","format":"html"}}`
			if capability.OpenAPI.OperationID == "crawlRead" {
				if _, err := capability.ValidateInput([]byte(`{"query":{"url":"https://example.org/","f":"raw"}}`)); err != nil {
					panic("legacy read rejected")
				}
				if _, err := capability.ValidateInput([]byte(`{"query":{"url":"https://example.org/","f":"raw","follow":"all"}}`)); err == nil {
					panic("unsupported redirect policy accepted")
				}
				good, bad = `{"query":{"url":"https://example.org/","f":"raw","follow":"safe"}}`, `{"query":{"url":"file:///etc/hosts","f":"raw"}}`
			} else if p.name == "crawl4ai" {
				good, bad = `{"body":{"url":"https://example.org/","f":"raw"}}`, `{"body":{"url":"file:///etc/hosts","f":"raw"}}`
			}
			if _, err := capability.ValidateInput([]byte(good)); err != nil {
				panic(err)
			}
			if _, err := capability.ValidateInput([]byte(bad)); err == nil {
				panic("unsafe request accepted")
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), append(data, '\n'), 0644); err != nil {
			panic(err)
		}
		fmt.Println(p.name, validated.Digest)
	}
}
