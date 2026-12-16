-module(hardcoded_cookie).
-export([f/1]).

f(Cookie) ->
    erlang:set_cookie(node(), 'secret_cookie'),
    erlang:set_cookie(secret),
    auth:set_cookie(node(), "secret"),
    erlang:set_cookie(node(), Cookie),
    erlang:get_cookie().