-module(tls_verify_none).
-export([f/1, g/2]).

f(H) ->
    ssl:connect(H, 443, [{verify, verify_none}]),
    httpc:request(get, {"https://x", []}, [{ssl, [{verify, verify_peer}]}], []),
    #{verify => verify_none}.

g(#{verify := verify_none}, Opts) ->
    case Opts of
        [{verify, verify_none}] -> insecure;
        _ -> Opts#{verify := verify_none}
    end;
g(_, Opts) when Opts =:= [{verify, verify_none}] ->
    F = fun({verify, verify_none}) -> no; (_) -> [{verify, verify_none}] end,
    F(Opts).
