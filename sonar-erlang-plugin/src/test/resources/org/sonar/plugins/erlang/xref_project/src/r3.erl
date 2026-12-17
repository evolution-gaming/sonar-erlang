-module(r3).
-export([a/1, b/1, c/1, d/1, h/1, h2/1, e/0]).
-deprecated([{d, 1}]).
-include("r3.hrl").

a(Bin) -> binary_to_term(Bin).

b(C) -> ?RUN(C).

c(X) -> nomod:nofun(X).

d(X) -> lists:nosuchfun(X).

unused_local() -> ok.

e() -> erlang:now().
