-module(infinite_timeout).
-export([f/1]).

f(S) ->
    gen_server:call(S, ping, infinity),
    gen_statem:call(S, ping, infinity),
    gen_statem:call(S, ping, {dirty_timeout, infinity}),
    gen_statem:call(S, ping, {clean_timeout, infinity}),
    gen_statem:call(S, ping, {dirty_timeout, 5000}),
    gen_server:call(S, ping, 5000),
    gen_server:call(S, ping).
