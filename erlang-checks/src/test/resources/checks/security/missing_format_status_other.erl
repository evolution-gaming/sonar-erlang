-module(missing_format_status_other).
-behaviour(supervisor).
-export([init/1]).

-record(state, {api_key}).

init(_) ->
    {ok, {#{}, []}}.