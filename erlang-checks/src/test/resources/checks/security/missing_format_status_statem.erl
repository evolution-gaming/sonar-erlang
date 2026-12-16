-module(missing_format_status_statem).
-behavior(gen_statem).
-export([init/1]).

-record(data, {name, client_secret}).
-record(opts, {list = [{password, x}], name}).

init(_) ->
    {ok, idle, #data{}}.