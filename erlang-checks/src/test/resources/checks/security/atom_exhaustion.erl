-module(atom_exhaustion).
-export([f/1]).

f(X) ->
    A = list_to_atom(X),
    B = binary_to_atom(X, utf8),
    C = erlang:binary_to_atom(X),
    D = list_to_atom("constant"),
    E = list_to_existing_atom(X),
    {A, B, C, D, E}.