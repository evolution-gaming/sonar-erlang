-module(hardcoded_password).
-export([f/0, g/0, connector_example/0, login_test/0, h/0]).

f() ->
    A = [{user, "app"}, {password, "Sup3r"}],
    B = [{password, <<"s3cret">>}],
    C = #{client_secret => "abc"},
    D = [{password, ""}, {password, os:getenv("PW")}],
    {A, B, C, D}.

g() ->
    [{password, "******"}, {password, <<"<password>">>}, {secret, "${DB_SECRET}"}, {api_key, ~"xxxx"}].

connector_example() ->
    #{password => <<"public">>}.

login_test() ->
    [{password, "secret"}].

h() ->
    F = fun() -> [{pwd, "real"}] end,
    {F, [{password, <<"***", "real">>}]}.
