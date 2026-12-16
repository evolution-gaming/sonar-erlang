-module(multiline_strings).

-moduledoc """
Module documentation with a blank line:

still documentation.
""".

-export([f/0]).

f() ->
    A = """
        first line

        third line
        """,
    B = """
        raw \\n text
        """,
    {A, B}.
