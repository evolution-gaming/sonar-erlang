-module(el).
-export([f/1, g/1]).

f(X) -> io:format("~p ~p ~p ~p ~p ~p ~p ~p ~p ~p ~p ~p ~p~n", [X, X, X, X, X, X, X, X, X, X, X, X, X]).

g(X) ->	X + 1.