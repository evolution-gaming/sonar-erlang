-module(regex_injection).
-export([f/2]).

f(Line, Prefix) ->
    re:run(Line, "^" ++ Prefix),
    re:compile(Prefix),
    re:replace(Line, <<Prefix/binary, ".*">>, <<>>),
    re:split(Line, Prefix),
    re:run(Line, "^[a-z]+$"),
    {ok, MP} = re:compile("^a+$", [unicode]),
    re:run(Line, MP, [global]).