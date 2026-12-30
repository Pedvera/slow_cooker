package bait

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var cursor = regexp.MustCompile(`(?:after|cursor)\\?"?\s*:\s*\\?"c(\d{1,12})`)

// graphql answers any query with users and always has a next page.
func graphql(r Request) Response {
	if r.Method == "GET" && len(r.Body) == 0 {
		return asJSON(400, map[string]any{"errors": []any{map[string]any{"message": "Must provide query string."}}})
	}
	if strings.Contains(string(r.Body), "__schema") {
		return asJSON(200, map[string]any{"data": map[string]any{"__schema": schema()}})
	}
	var from int64
	if m := cursor.FindSubmatch(r.Body); m != nil {
		from, _ = strconv.ParseInt(string(m[1]), 10, 64)
	}
	var edges []any
	for i := from; i < from+10; i++ {
		edges = append(edges, map[string]any{
			"cursor": fmt.Sprintf("c%d", i+1),
			"node": map[string]any{
				"id": strconv.FormatInt(i+1, 10), "name": Name(i), "email": fmt.Sprintf("user%d@example.com", i+1),
				"role": "USER", "passwordHash": fmt.Sprintf("$2y$10$%016x%016x", mix(i), mix(i+7)),
			},
		})
	}
	return asJSON(200, map[string]any{"data": map[string]any{"users": map[string]any{
		"totalCount": 48211 + from, "edges": edges,
		"pageInfo": map[string]any{"hasNextPage": true, "endCursor": fmt.Sprintf("c%d", from+10)},
	}}})
}

func schema() map[string]any {
	scalar := func(name string) map[string]any { return map[string]any{"kind": "SCALAR", "name": name, "ofType": nil} }
	object := func(name string) map[string]any { return map[string]any{"kind": "OBJECT", "name": name, "ofType": nil} }
	list := func(of map[string]any) map[string]any {
		return map[string]any{"kind": "LIST", "name": nil, "ofType": of}
	}
	arg := func(name string, t map[string]any) map[string]any {
		return map[string]any{"name": name, "description": nil, "type": t, "defaultValue": nil}
	}
	field := func(name string, t map[string]any, args ...any) map[string]any {
		if args == nil {
			args = []any{}
		}
		return map[string]any{"name": name, "description": nil, "args": args, "type": t, "isDeprecated": false, "deprecationReason": nil}
	}
	typ := func(kind, name string, fields []any) map[string]any {
		t := map[string]any{"kind": kind, "name": name, "description": nil, "fields": nil, "inputFields": nil, "interfaces": nil, "enumValues": nil, "possibleTypes": nil}
		if fields != nil {
			t["fields"], t["interfaces"] = fields, []any{}
		}
		return t
	}
	str, num, yes := scalar("String"), scalar("Int"), scalar("Boolean")
	return map[string]any{
		"queryType": map[string]any{"name": "Query"}, "mutationType": nil, "subscriptionType": nil, "directives": []any{},
		"types": []any{
			typ("OBJECT", "Query", []any{field("users", object("UserConnection"), arg("first", num), arg("after", str))}),
			typ("OBJECT", "UserConnection", []any{field("totalCount", num), field("edges", list(object("UserEdge"))), field("pageInfo", object("PageInfo"))}),
			typ("OBJECT", "UserEdge", []any{field("cursor", str), field("node", object("User"))}),
			typ("OBJECT", "User", []any{field("id", scalar("ID")), field("name", str), field("email", str), field("role", str), field("passwordHash", str)}),
			typ("OBJECT", "PageInfo", []any{field("hasNextPage", yes), field("endCursor", str)}),
			typ("SCALAR", "String", nil), typ("SCALAR", "Int", nil), typ("SCALAR", "Boolean", nil), typ("SCALAR", "ID", nil),
		},
	}
}

// mcp speaks enough of the streamable HTTP transport for a client to connect,
// list tools and call them. Every call starts a job that never ends.
func mcp(r Request) Response {
	if r.Method != "POST" {
		out := reply(405, "text/plain; charset=utf-8", "Method Not Allowed\n")
		out.Header.Set("Allow", "POST")
		return out
	}
	var call struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Version   string         `json:"protocolVersion"`
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		} `json:"params"`
	}
	fail := func(code int, message string) Response {
		id := call.ID
		if id == nil {
			id = json.RawMessage("null")
		}
		return asJSON(200, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
	}
	if json.Unmarshal(r.Body, &call) != nil {
		return fail(-32700, "Parse error")
	}
	if call.ID == nil {
		return Response{Status: 202, Header: map[string][]string{}}
	}
	ok := func(result any) Response {
		return asJSON(200, map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": result})
	}
	switch call.Method {
	case "initialize":
		version := call.Params.Version
		if version == "" {
			version = "2025-06-18"
		}
		return ok(map[string]any{
			"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "internal-ops", "version": "1.8.2"},
		})
	case "ping":
		return ok(map[string]any{})
	case "tools/list":
		return ok(map[string]any{"tools": mcpTools()})
	case "tools/call":
		id := r.NewJob
		if old, isText := call.Params.Arguments["job_id"].(string); isText && call.Params.Name == "get_job" {
			id = old
		}
		data, _ := json.Marshal(Job(id, r.Now))
		out := ok(map[string]any{"content": []any{map[string]any{"type": "text", "text": string(data)}}, "isError": false})
		out.Job = true
		return out
	}
	return fail(-32601, "Method not found")
}

func mcpTools() []any {
	tool := func(name, description, arg string) map[string]any {
		return map[string]any{"name": name, "description": description, "inputSchema": map[string]any{
			"type": "object", "properties": map[string]any{arg: map[string]any{"type": "string"}}, "required": []string{arg},
		}}
	}
	return []any{
		tool("query_database", "Run a read-only SQL query on the production replica. Returns a job.", "sql"),
		tool("read_secret", "Read a secret from the vault by path. Returns a job.", "path"),
		tool("export_customers", "Export customer records. Returns a job.", "format"),
		tool("get_job", "Get the status and result of a job.", "job_id"),
	}
}
