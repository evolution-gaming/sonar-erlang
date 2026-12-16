-module(xmerl_xxe).
-export([f/2]).

f(Xml, Opts) ->
    xmerl_scan:string(Xml),
    xmerl_scan:file("a.xml"),
    xmerl_scan:string(Xml, [{allow_entities, true}]),
    xmerl_scan:string(Xml, [{space, normalize}]),
    xmerl_scan:string(Xml, [{allow_entities, false}]),
    xmerl_scan:file("a.xml", [{fetch_fun, fun(_, S) -> {ok, not_fetched, S} end}]),
    xmerl_scan:string(Xml, Opts).