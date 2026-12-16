-module(hardcoded_cookie).
-export([f/1]).

f(Cookie) ->
    erlang:set_cookie(node(), 'secret_cookie'),
    erlang:set_cookie(secret),
    auth:set_cookie(node(), "secret"),
    erlang:set_cookie(node(), Cookie),
    erlang:set_cookie(node(), list_to_atom("secret")),
    erlang:set_cookie(binary_to_atom(<<"secret">>, utf8)),
    erlang:set_cookie(node(), list_to_atom(os:getenv("COOKIE"))),
    set_cookie(node(), 'not_the_distribution_cookie'),
    erlang:get_cookie().

%% erlang:set_cookie/2 is not auto-imported, so this local function may share its name.
set_cookie(_Name, _Value) ->
    ok.