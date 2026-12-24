# SPDX-FileCopyrightText: 2024 ash_ai contributors <https://github.com/ash-project/ash_ai/graphs/contributors>
#
# SPDX-License-Identifier: MIT

defmodule AshAi.Mcp.ToolScopesTest do
  use ExUnit.Case, async: true

  defmodule Record do
    use Ash.Resource, domain: AshAi.Mcp.ToolScopesTest.Domain

    actions do
      action :report, :map do
        run fn _, _ -> {:ok, %{ok: true}} end
      end
    end
  end

  defmodule Domain do
    use Ash.Domain, extensions: [AshAi], validate_config_inclusion?: false

    resources do
      resource Record
    end

    mcp_resources do
      mcp_live :summary, "ui://example/summary", Example.SummaryLive do
        oauth scopes: ["reports:read"]
      end

      mcp_live :report, "ui://example/report", Example.ReportLive do
        oauth scopes: ["reports:read", "reports:export"]
      end
    end

    tools do
      tool :protected_report, Record, :report do
        oauth scopes: ["reports:read", "reports:export"]
        meta %{"example/title" => "Report"}
        ui "ui://example/report"
      end

      tool :public_report, Record, :report, _meta: %{"example/title" => "Public"}
    end
  end

  defp rpc(method, params, opts \\ []) do
    Plug.Test.conn(:post, "/", %{
      "jsonrpc" => "2.0",
      "id" => 1,
      "method" => method,
      "params" => params
    })
    |> AshAi.Mcp.Router.call([actions: [{Record, :*}]] ++ opts)
    |> Map.fetch!(:resp_body)
    |> Jason.decode!()
    |> Map.fetch!("result")
  end

  def html(%{name: :report}), do: {:ok, "<html>shell</html>"}
  def connect_domains(_), do: ["wss://example.test"]

  def mount(%{live_view: Example.SummaryLive}, _), do: {:ok, %{"ticket" => "summary-ticket"}}

  def mount(%{live_view: Example.ReportLive}, pid) do
    send(pid, :mounted)
    {:ok, %{"ticket" => "test-ticket"}}
  end

  test "mount tools enforce the resource allowlist, arguments and OAuth grants before rendering" do
    opts = [live_view: {__MODULE__, self()}, oauth_scopes: ["reports:read", "reports:export"]]
    params = %{"name" => "mount_liveview", "arguments" => %{"uri" => "ui://example/report"}}
    refute Enum.any?(rpc("tools/list", %{})["tools"], &(&1["name"] == "mount_liveview"))

    assert %{"tools" => []} =
             rpc("tools/list", %{}, [tools: [:mount_liveview], mcp_resources: []] ++ opts)

    assert %{"tools" => [tool]} = rpc("tools/list", %{}, [tools: [:mount_liveview]] ++ opts)
    assert tool["_meta"]["ui"] == %{"visibility" => ["app"]}

    assert tool["inputSchema"]["properties"]["uri"]["enum"] == [
             "ui://example/report",
             "ui://example/summary"
           ]

    refute Map.has_key?(tool, "securitySchemes")
    reader = Keyword.put(opts, :oauth_scopes, ["reports:read"])
    summary = put_in(params, ["arguments", "uri"], "ui://example/summary")
    assert rpc("tools/call", summary, reader)["_meta"]["live_view"]["ticket"] == "summary-ticket"
    assert rpc("tools/call", params, reader)["isError"]
    assert rpc("tools/call", params, Keyword.put(opts, :mcp_resources, [:summary]))["isError"]

    for args <- [
          %{},
          %{"uri" => 1},
          %{"uri" => "ui://example/unknown"},
          %{"uri" => "ui://example/report", "oauth_scopes" => ["reports:export"]}
        ] do
      assert rpc("tools/call", Map.put(params, "arguments", args), opts)["isError"]
    end

    refute_received :mounted

    assert %{"contents" => [item]} =
             rpc("resources/read", %{"uri" => "ui://example/report"}, opts)

    assert item["text"] == "<html>shell</html>"
    assert item["_meta"]["ui"]["csp"]["connectDomains"] == ["wss://example.test"]

    assert rpc("tools/call", params, opts) == %{
             "content" => [],
             "_meta" => %{"live_view" => %{"ticket" => "test-ticket"}}
           }

    assert_received :mounted
  end

  test "scopes are advertised without hiding tools or dropping UI metadata" do
    tools = rpc("tools/list", %{})["tools"]
    tool = Enum.find(tools, &(&1["name"] == "protected_report"))

    assert tool["securitySchemes"] == [
             %{"type" => "oauth2", "scopes" => ["reports:read", "reports:export"]}
           ]

    assert tool["_meta"]["securitySchemes"] == tool["securitySchemes"]
    assert tool["_meta"]["example/title"] == "Report"

    assert Enum.find(tools, &(&1["name"] == "public_report"))["_meta"]["example/title"] ==
             "Public"

    assert tool["_meta"]["ui"]["resourceUri"] == "ui://example/report"
    refute Enum.find(tools, &(&1["name"] == "public_report"))["securitySchemes"]
  end

  test "all scopes are required before argument transformation" do
    params = %{"name" => "protected_report", "arguments" => %{}}

    for opts <- [[], [oauth_scopes: []], [oauth_scopes: ["reports:read"]]] do
      opts =
        Keyword.put(opts, :tool_argument_transformer, fn _, _, _ -> flunk("unauthorized call") end)

      assert rpc("tools/call", params, opts)["isError"]
    end

    assert %{"isError" => false} =
             rpc("tools/call", params, oauth_scopes: ["reports:export", "reports:read"])

    assert %{"isError" => false} = rpc("tools/call", %{"name" => "public_report"})
  end
end
