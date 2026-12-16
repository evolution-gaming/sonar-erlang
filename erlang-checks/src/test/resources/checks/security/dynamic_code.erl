-module(dynamic_code).
-export([f/2]).

f(Exprs, Bin) ->
    erl_eval:exprs(Exprs, []),
    file:eval("init.erl"),
    compile:forms(Exprs),
    code:load_binary(m, "m.beam", Bin),
    erlang:load_module(m, Bin),
    code:load_file(m).