-module(xmerl_xxe).
-export([f/2]).
-define(XML_OPTS, {allow_entities, true}).

f(Xml, Opts) ->
    xmerl_scan:string(Xml),
    xmerl_scan:file("a.xml"),
    xmerl_scan:string(Xml, [{allow_entities, true}]),
    xmerl_scan:string(Xml, [{space, normalize}]),
    xmerl_scan:string(Xml, [{allow_entities, false}]),
    xmerl_scan:file("a.xml", [{fetch_fun, fun(_, S) -> {ok, not_fetched, S} end}]),
    xmerl_scan:string(Xml, Opts),
    xmerl_scan:file("a.xml", [{allow_entities, true}]),
    xmerl_scan:string(Xml, []),
    xmerl_scan:string(Xml, [{space, normalize} | Opts]),
    xmerl_scan:string(Xml, [Opts]),
    xmerl_scan:string(Xml, [?XML_OPTS]),
    xmerl_scan:string(Xml, [{allow_entities, false}, {allow_entities, true}]),
    xmerl_scan:string(Xml, [{allow_entities, true}, {allow_entities, false}]),
    xmerl_scan:string(Xml, [{allow_entities, Opts}]),
    xmerl_scan:string(Xml, [{allow_entities, false}, {fetch_external_DTD, true}]),
    xmerl_scan:string(Xml, [{allow_entities, false}, {fetch_external_DTD, false}, {quiet, true}]),
    xmerl_scan:string(Xml, [{allow_entities, false}, {fetch_external_DTD, true}, {fetch_external_DTD, false}]),
    xmerl_scan:string(Xml, [{allow_entities, false}, {fetch_external_DTD, Opts}]),
    xmerl_scan:string(Xml, [{allow_entities, true}, {fetch_external_DTD, Opts}]),
    xmerl_scan:string(Xml, [quiet, {allow_entities, true}]),
    xmerl_scan:string(Xml, [{allow_entities, false}, {fetch_external_DTD, true}, {fetch_external_DTD, Opts}]),
    xmerl_scan:file("a.xml", [{allow_entities, false}, {fetch_external_DTD, true}]),
    xmerl_sax_parser:stream(Xml, []),
    xmerl:export_simple([], xmerl_xml).