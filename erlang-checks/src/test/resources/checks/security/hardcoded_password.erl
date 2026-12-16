-module(hardcoded_password).
-export([f/0, g/0, connector_example/0, login_test/0, h/0, k/0, m/0]).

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

k() ->
    [{db_password, "a1"},
     {root_pwd, "a2"},
     {aws_secret_access_key, "a3"},
     {'Password', "a4"},
     {password_hash, "a5"}].

m() ->
    {#{<<"password">> => <<"x1">>},
     {"api_key", "abc"},
     [{"SSL_PWD", <<"ssl_pwd">>}]}.
