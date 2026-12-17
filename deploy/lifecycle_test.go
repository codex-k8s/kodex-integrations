// Package lifecycle exercises the Helm CLI with isolated, synthetic release storage.
// Пакет lifecycle проверяет Helm с изолированным хранилищем синтетического релиза.
package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	openapiv2 "github.com/google/gnostic-models/openapiv2"
	"google.golang.org/protobuf/proto"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"
)

// namespace matches the only namespace allowed by the chart.
// namespace задаёт единственное пространство имён, разрешённое шаблоном.
const namespace = "kodex-integrations"

// discovery describes only the resource types needed by this chart and Helm history.
// discovery описывает только виды ресурсов шаблона, тестового тома и истории Helm.
func discovery() map[string]any {
	groups := meta.APIGroupList{}
	resources := map[string]map[string]string{
		"v1":                           {"secrets": "Secret", "services": "Service", "configmaps": "ConfigMap", "persistentvolumeclaims": "PersistentVolumeClaim"},
		"apps/v1":                      {"deployments": "Deployment"},
		"networking.k8s.io/v1":         {"networkpolicies": "NetworkPolicy"},
		"rbac.authorization.k8s.io/v1": {"roles": "Role", "rolebindings": "RoleBinding"},
	}
	out := map[string]any{"/version": map[string]string{"major": "1", "minor": "34", "gitVersion": "v1.34.0"}, "/api": meta.APIVersions{Versions: []string{"v1"}}}
	for version, types := range resources {
		path := "/api/v1"
		if version != "v1" {
			path = "/apis/" + version
			gv := meta.GroupVersionForDiscovery{GroupVersion: version, Version: "v1"}
			groups.Groups = append(groups.Groups, meta.APIGroup{Name: strings.TrimSuffix(version, "/v1"), Versions: []meta.GroupVersionForDiscovery{gv}, PreferredVersion: gv})
		}
		list := meta.APIResourceList{GroupVersion: version}
		for name, kind := range types {
			list.APIResources = append(list.APIResources, meta.APIResource{Name: name, Kind: kind, Namespaced: true, Verbs: meta.Verbs{"create", "get", "list", "patch", "update", "delete"}})
		}
		out[path] = list
	}
	out["/apis"] = groups
	return out
}

// fixture accepts desired objects from Helm and keeps the release history entirely in memory.
// It does not model field ownership, defaulting, reconciliation, admission or readiness.
// fixture принимает желаемые объекты Helm и держит всю историю релиза в памяти.
// Владение полями, значения по умолчанию, контроллеры, допуск и готовность не имитируются.
type fixture struct {
	// mu serializes concurrent requests and test observations.
	// mu разделяет параллельные запросы и проверки состояния.
	mu sync.Mutex
	// schema serves the verified Kubernetes OpenAPI document as protobuf.
	// schema содержит проверенную схему Kubernetes OpenAPI в формате protobuf.
	schema []byte
	// docs contains read-only discovery responses for the chart.
	// docs содержит неизменяемые описания используемых ресурсов.
	docs map[string]any
	// objects holds test resources indexed by their full request path.
	// objects хранит тестовые ресурсы по полному пути запроса.
	objects map[string]*unstructured.Unstructured
}

// readObject decodes the client-go release envelope and full manifests submitted by Helm 4.
// readObject разбирает оболочку релиза client-go и полные манифесты, переданные Helm 4.
func readObject(r *http.Request) (*unstructured.Unstructured, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte("k8s\x00")) {
		var envelope runtime.Unknown
		var release core.Secret
		if err := envelope.Unmarshal(data[4:]); err != nil || envelope.Kind != "Secret" || release.Unmarshal(envelope.Raw) != nil {
			return nil, fmt.Errorf("invalid release envelope")
		}
		release.APIVersion, release.Kind = "v1", "Secret"
		data, err = json.Marshal(&release)
		if err != nil {
			return nil, err
		}
	} else if !json.Valid(data) {
		data, err = yaml.YAMLToJSON(data)
		if err != nil {
			return nil, err
		}
	}
	obj := &unstructured.Unstructured{}
	return obj, obj.UnmarshalJSON(data)
}

// ServeHTTP implements discovery, exact reads, release queries and local mutations only.
// ServeHTTP поддерживает описание ресурсов, точные чтения, выборку релизов и локальные изменения.
func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path
	send := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	if path == "/openapi/v2" && r.Method == "GET" {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(f.schema)
		return
	}
	if path == "/openapi/v3" {
		send(404, meta.Status{Status: "Failure", Reason: meta.StatusReasonNotFound, Code: 404})
		return
	}
	if doc, ok := f.docs[path]; ok && r.Method == "GET" {
		send(200, doc)
		return
	}
	if !strings.Contains(path, "/namespaces/"+namespace+"/") {
		send(400, meta.Status{Status: "Failure", Message: "unexpected resource", Code: 400})
		return
	}
	if r.Method == "GET" && strings.HasSuffix(path, "/secrets") {
		selector, err := labels.Parse(r.URL.Query().Get("labelSelector"))
		if err != nil {
			send(400, meta.Status{Code: 400})
			return
		}
		list := unstructured.UnstructuredList{}
		list.SetAPIVersion("v1")
		list.SetKind("SecretList")
		for key, obj := range f.objects {
			if strings.HasPrefix(key, path+"/") && selector.Matches(labels.Set(obj.GetLabels())) {
				list.Items = append(list.Items, *obj)
			}
		}
		send(200, &list)
		return
	}
	if r.Method == "GET" || r.Method == "DELETE" {
		obj, ok := f.objects[path]
		if !ok {
			send(404, meta.Status{Status: "Failure", Reason: meta.StatusReasonNotFound, Code: 404})
			return
		}
		if r.Method == "DELETE" && !r.URL.Query().Has("dryRun") {
			delete(f.objects, path)
		}
		send(200, obj)
		return
	}
	obj, err := readObject(r)
	if err != nil || obj.GetName() == "" || obj.GetNamespace() != "" && obj.GetNamespace() != namespace {
		send(400, meta.Status{Code: 400, Message: "expected full object"})
		return
	}
	obj.SetNamespace(namespace)
	switch r.Method {
	case "POST":
		path += "/" + obj.GetName()
		if _, ok := f.objects[path]; ok {
			send(409, meta.Status{Reason: meta.StatusReasonAlreadyExists, Code: 409})
			return
		}
	case "PUT", "PATCH":
		if !strings.HasSuffix(path, "/"+obj.GetName()) {
			send(400, meta.Status{Code: 400, Message: "unexpected object name"})
			return
		}
	default:
		send(405, meta.Status{Code: 405})
		return
	}
	if !r.URL.Query().Has("dryRun") {
		f.objects[path] = obj
	}
	send(200, obj)
}

// operatorObjects supplies synthetic state outside the release. A removal or replacement
// must be observable, even when both services have been disabled.
// operatorObjects задаёт синтетические данные вне релиза. Удаление и подмена должны
// обнаруживаться даже после отключения обеих служб.
func operatorObjects() map[string]*unstructured.Unstructured {
	out := map[string]*unstructured.Unstructured{}
	for path, kind := range map[string]string{
		"/api/v1/namespaces/kodex-system/configmaps/search-integrations-ca":                           "ConfigMap",
		"/api/v1/namespaces/" + namespace + "/persistentvolumeclaims/fixture-data":                    "PersistentVolumeClaim",
		"/apis/networking.k8s.io/v1/namespaces/" + namespace + "/networkpolicies/search-default-deny": "NetworkPolicy",
		"/api/v1/namespaces/" + namespace + "/secrets/searxng-edge":                                   "Secret",
		"/api/v1/namespaces/" + namespace + "/secrets/searxng-edge-v2":                                "Secret",
		"/api/v1/namespaces/" + namespace + "/secrets/crawl4ai-edge":                                  "Secret",
		"/api/v1/namespaces/" + namespace + "/secrets/test-server":                                    "Secret",
	} {
		object := &unstructured.Unstructured{}
		object.SetAPIVersion("v1")
		if kind == "NetworkPolicy" {
			object.SetAPIVersion("networking.k8s.io/v1")
		}
		object.SetName(filepath.Base(path))
		object.SetNamespace(filepath.Base(filepath.Dir(filepath.Dir(path))))
		object.SetKind(kind)
		object.SetAnnotations(map[string]string{"fixture": "retained-" + object.GetName()})
		if kind == "PersistentVolumeClaim" {
			object.Object["spec"] = map[string]any{"volumeName": "fixture-volume"}
		}
		out[path] = object
	}
	return out
}

// check verifies the entire resource inventory, original operator state and effective
// scale, image and Secret references of each installed service after a Helm command.
// check проверяет полный состав объектов, неизменность данных оператора, масштаб,
// образы и привязки Secret каждой установленной службы после команды Helm.
func (f *fixture) check(t *testing.T, revision int, scales map[string]int64, digest, edge string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	expected := operatorObjects()
	for key, obj := range expected {
		if !reflect.DeepEqual(f.objects[key], obj) {
			t.Fatalf("operator object changed: %s", key)
		}
	}
	for i := 1; i <= revision; i++ {
		key := fmt.Sprintf("/api/v1/namespaces/%s/secrets/sh.helm.release.v1.search.v%d", namespace, i)
		status := "superseded"
		if i == revision {
			status = "deployed"
		}
		if f.objects[key] == nil || f.objects[key].GetLabels()["status"] != status {
			t.Fatalf("unexpected status for revision %d", i)
		}
		expected[key] = nil
	}
	if len(scales) > 0 {
		for _, kind := range []string{"roles", "rolebindings"} {
			expected["/apis/rbac.authorization.k8s.io/v1/namespaces/"+namespace+"/"+kind+"/search-integrations"] = nil
		}
		f.checkRole(t, scales)
	}
	for app, want := range scales {
		for _, prefix := range []string{"/api/v1/namespaces/" + namespace + "/services/", "/api/v1/namespaces/" + namespace + "/configmaps/",
			"/apis/apps/v1/namespaces/" + namespace + "/deployments/", "/apis/networking.k8s.io/v1/namespaces/" + namespace + "/networkpolicies/"} {
			expected[prefix+app] = nil
		}
		obj := f.objects[deploymentPath+app]
		if obj == nil || obj.GetAnnotations()["meta.helm.sh/release-name"] != "search" ||
			obj.GetAnnotations()["meta.helm.sh/release-namespace"] != namespace {
			t.Fatalf("missing or unowned deployment %s", app)
		}
		got, ok, _ := unstructured.NestedInt64(obj.Object, "spec", "replicas")
		if !ok || got != want {
			t.Fatalf("unexpected scale for %s: %d", app, got)
		}
		pod, _, _ := unstructured.NestedMap(obj.Object, "spec", "template", "spec")
		var spec core.PodSpec
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(pod, &spec); err != nil {
			t.Fatal(err)
		}
		if len(spec.Containers) != 2 || spec.Containers[1].Image != "test.invalid/"+app+"@sha256:"+strings.Repeat(digest, 64) {
			t.Fatalf("wrong image for %s", app)
		}
		expectedSecret := app + "-edge"
		if app == "searxng" {
			expectedSecret = edge
		}
		found := false
		for _, volume := range spec.Volumes {
			if volume.Name == "edge" && volume.Secret != nil && volume.Secret.SecretName == expectedSecret {
				found = true
			}
		}
		if !found {
			t.Fatalf("wrong edge credential reference for %s", app)
		}
	}
	if len(expected) != len(f.objects) {
		t.Fatalf("unexpected resource count: got %d, want %d", len(f.objects), len(expected))
	}
	for key := range expected {
		if f.objects[key] == nil {
			t.Fatalf("missing %s", key)
		}
	}
}

// checkRole verifies both RBAC rules after partial removal, while check holds the lock.
// checkRole проверяет обе записи RBAC после частичного удаления под блокировкой check.
func (f *fixture) checkRole(t *testing.T, scales map[string]int64) {
	t.Helper()
	obj := f.objects["/apis/rbac.authorization.k8s.io/v1/namespaces/"+namespace+"/roles/search-integrations"]
	var role rbac.Role
	if obj == nil || runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &role) != nil || len(role.Rules) != 2 {
		t.Fatal("expected scoped role")
	}
	var names []string
	for _, name := range []string{"searxng", "crawl4ai"} {
		if _, ok := scales[name]; ok {
			names = append(names, name)
		}
	}
	expected := []rbac.PolicyRule{
		{APIGroups: []string{"apps"}, Resources: []string{"deployments"}, ResourceNames: names, Verbs: []string{"get"}},
		{APIGroups: []string{"apps"}, Resources: []string{"deployments/scale"}, ResourceNames: names, Verbs: []string{"update"}},
	}
	if !reflect.DeepEqual(role.Rules, expected) {
		t.Fatal("role exceeds the selected services")
	}
}

// deploymentPath selects the two exact objects observed by Helm lookup.
// deploymentPath указывает на два объекта, которые читает Helm через lookup.
const deploymentPath = "/apis/apps/v1/namespaces/" + namespace + "/deployments/"

// scale simulates a change made outside Helm. A value of two exercises the drift guard.
// scale имитирует смену масштаба вне Helm. Значение два проверяет отказ при расхождении.
func (f *fixture) scale(t *testing.T, name string, value int64) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := unstructured.SetNestedField(f.objects[deploymentPath+name].Object, value, "spec", "replicas"); err != nil {
		t.Fatal(err)
	}
}

// pinnedSchema loads the same offline specification as the Python render tests.
// pinnedSchema загружает ту же локальную схему, что и проверки манифестов на Python.
func pinnedSchema(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(os.Getenv("KUBERNETES_SCHEMA"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != "d3b0cdc2fda15c753206d25ab459dc7c12df64e2fd652b6809687471ea751c37" {
		t.Fatal("expected pinned Kubernetes v1.34.0 schema")
	}
	spec, err := openapiv2.ParseDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := proto.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

// TestSearchLifecycle executes the actual Helm binary against a private, loopback-only fixture.
// TestSearchLifecycle запускает настоящий Helm с имитацией хранилища только на локальном порту.
func TestSearchLifecycle(t *testing.T) {
	f := &fixture{schema: pinnedSchema(t), docs: discovery(), objects: operatorObjects()}
	srv := httptest.NewServer(f)
	defer srv.Close()
	home := t.TempDir()
	config := filepath.Join(home, "config")
	kubeconfig := fmt.Sprintf(`{
		"kind":"Config", "apiVersion":"v1", "current-context":"test",
		"clusters":[{"name":"test","cluster":{"server":%q}}],
		"contexts":[{"name":"test","context":{"cluster":"test","user":"test"}}],
		"users":[{"name":"test","user":{}}]
	}`, srv.URL)
	if err := os.WriteFile(config, []byte(kubeconfig), 0600); err != nil {
		t.Fatal(err)
	}
	helm := func(action, digest string, sets ...string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		args := []string{"--kube-apiserver", srv.URL, "--kubeconfig", config, "--namespace", namespace, action, "search", "--timeout", "6s"}
		if action != "uninstall" {
			args = append(args, "./search",
				"--set", "managed=true,gatewayNamespace=kodex-system",
				"--set", "proxyIPv4=192.0.2.10,crawl4ai.proxyIPv4=192.0.2.11",
				"--set", "searxng.serverSecret=test-server,searxng.engines={bing}",
				"--set", "edgeImage=test.invalid/edge@sha256:"+strings.Repeat("a", 64))
			for _, name := range []string{"searxng", "crawl4ai"} {
				args = append(args, "--set", name+".enabled=true,"+name+".edgeSecret="+name+"-edge,"+name+".image=test.invalid/"+name+"@sha256:"+strings.Repeat(digest, 64))
			}
			for _, setting := range sets {
				args = append(args, "--set", setting)
			}
		}
		cmd := exec.CommandContext(ctx, "helm", args...)
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "KUBECONFIG=" + config}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("helm %s: %w %s", action, err, stderr.String())
		}
		return nil
	}
	apply := func(action, digest string, sets ...string) {
		t.Helper()
		if err := helm(action, digest, sets...); err != nil {
			t.Fatal(err)
		}
	}
	stopped := map[string]int64{"searxng": 0, "crawl4ai": 0}
	apply("install", "b")
	f.check(t, 1, stopped, "b", "searxng-edge")

	// Отдельно проверяем lookup при несовместимом и допустимом внешнем изменении.
	f.scale(t, "searxng", 2)
	if err := helm("upgrade", "c"); err == nil || !strings.Contains(err.Error(), "invalid existing managed Deployment") {
		t.Fatalf("expected scale guard, got %v", err)
	}
	f.check(t, 1, map[string]int64{"searxng": 2, "crawl4ai": 0}, "b", "searxng-edge")
	f.scale(t, "searxng", 1)
	apply("upgrade", "b")
	f.check(t, 2, map[string]int64{"searxng": 1, "crawl4ai": 0}, "b", "searxng-edge")
	f.scale(t, "searxng", 0)

	// Возвращаем проверенные образы через новую ревизию, не возвращая прежний Secret или масштаб.
	rotated := "searxng.edgeSecret=searxng-edge-v2"
	apply("upgrade", "c", rotated)
	f.check(t, 3, stopped, "c", "searxng-edge-v2")
	apply("upgrade", "b", rotated)
	f.check(t, 4, stopped, "b", "searxng-edge-v2")
	apply("upgrade", "b", rotated, "crawl4ai.enabled=false")
	f.check(t, 5, map[string]int64{"searxng": 0}, "b", "searxng-edge-v2")
	apply("upgrade", "b", rotated, "searxng.enabled=false")
	f.check(t, 6, map[string]int64{"crawl4ai": 0}, "b", "searxng-edge-v2")
	apply("upgrade", "b", rotated)
	f.check(t, 7, stopped, "b", "searxng-edge-v2")
	apply("uninstall", "")
	f.check(t, 0, nil, "", "")

	// Новая установка использует сохранённые ресурсы без повторного выпуска ключей.
	apply("install", "b", rotated)
	f.check(t, 1, stopped, "b", "searxng-edge-v2")
	apply("upgrade", "b", rotated, "searxng.enabled=false,crawl4ai.enabled=false")
	f.check(t, 2, nil, "", "")
	apply("uninstall", "")
	f.check(t, 0, nil, "", "")
}
