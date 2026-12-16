-module(path_traversal).
-export([f/2, g/2]).

f(Dir, Name) ->
    file:read_file(filename:join(Dir, Name)),
    file:write_file(Dir ++ "/" ++ Name, <<>>),
    file:rename("/tmp/a", filename:join([Dir, Name])),
    file:read_file(Name),
    file:read_file("/etc/hosts"),
    file:read_file(filename:join(code:priv_dir(app), "x")),
    fun file:read_file/1.

g(Dir, Name) ->
    {ok, Safe} = filelib:safe_relative_path(Name, Dir),
    file:read_file(filename:join(Dir, Safe)).