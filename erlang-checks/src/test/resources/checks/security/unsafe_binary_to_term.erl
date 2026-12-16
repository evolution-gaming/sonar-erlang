-module(unsafe_binary_to_term).
-export([f/2]).

f(Bin, Opts) ->
    A = binary_to_term(Bin),
    B = erlang:binary_to_term(Bin, [used]),
    C = binary_to_term(Bin, [safe]),
    D = binary_to_term(Bin, [safe, used]),
    E = binary_to_term(Bin, Opts),
    {A, B, C, D, E}.