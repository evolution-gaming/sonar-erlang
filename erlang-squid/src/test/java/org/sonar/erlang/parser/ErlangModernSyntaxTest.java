/*
 * SonarQube Erlang Plugin
 * Copyright © 2012-2018 Tamas Kende <kende.tamas@gmail.com>
 * Copyright © 2018 Denes Hegedus (Cursor Insight Ltd.) <hegedenes@cursorinsight.com>
 * Copyright © 2020 Andris Raugulis <moo@arthepsy.eu>
 * Copyright © 2021 Daniils Petrovs <dpetrovs@evolution.com>
 * Copyright © 2026 MingMing Gui <ahqsgmm@gmail.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.sonar.erlang.parser;

import com.google.common.base.Joiner;
import org.junit.Test;
import org.sonar.sslr.parser.LexerlessGrammar;

import static org.sonar.sslr.tests.Assertions.assertThat;

/**
 * Syntax introduced in OTP 23 - OTP 29.
 */
public class ErlangModernSyntaxTest {
  private final LexerlessGrammar g = ErlangGrammarImpl.createGrammar();

  @Test
  public void featureAndCustomMapAttributes() {
    assertThat(g.rule(ErlangGrammarImpl.module))
      .matches("-feature(maybe_expr, enable).")
      .matches(code("-gateway(#{name => mqttsn,",
        "  callback_module => emqx_sn_gateway,",
        "  config_key_path => [gateway, mqttsn]})."))
      .matches("-unsafe([danger/1]).")
      .matches("-doc \"Some documentation.\".")
      .matches(code("-moduledoc \"\"\"", "Module documentation.", "\"\"\"."));
  }

  @Test
  public void ifElifElseAttributes() {
    assertThat(g.rule(ErlangGrammarImpl.module))
      .matches(code("-module(m).",
        "-if(?EMQX_RELEASE_EDITION == ee).",
        "-define(EDITION, ee).",
        "-elif(?OTP_RELEASE >= 27).",
        "-define(EDITION, ce).",
        "-else.",
        "-define(EDITION, other).",
        "-endif.",
        "f() -> ?EDITION."));
  }

  @Test
  public void digitSeparators() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      .matches("Timeout = 15_000")
      .matches("16#FF_FF")
      .matches("2#1010_1010 + 1")
      .matches("1_000.5e1_0")
      .matches("1.0e-10");
  }

  @Test
  public void maybeExpression() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      .matches(code("maybe",
        "  {ok, A} ?= a(),",
        "  true = A >= 0,",
        "  {ok, B} ?= b(),",
        "  A + B",
        "end"))
      .matches(code("maybe",
        "  {ok, A} ?= a(),",
        "  A",
        "else",
        "  error -> {error, a};",
        "  {error, _} = E -> E",
        "end"));
  }

  @Test
  public void maybeAndElseAsAtoms() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      .matches("X = maybe")
      .matches("{maybe, else}")
      .matches("foo(maybe)");
  }

  @Test
  public void maybeInModule() {
    assertThat(g.rule(ErlangGrammarImpl.module))
      .matches(code("-module(m).",
        "-feature(maybe_expr, enable).",
        "f(X) ->",
        "  maybe",
        "    {ok, A} ?= g(X),",
        "    A",
        "  else",
        "    _ -> error",
        "  end."));
  }

  @Test
  public void sigilsAndTripleQuotedStrings() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      .matches("~\"abc\"")
      .matches("~b\"abc\"")
      // sigil delimiters do not nest (EEP-66): ~s(a (b) is the string "a (b"
      .matches("~s(a (b)")
      .matches("~s(a \\) c)")
      .matches("~B[abc]")
      .matches("~S{abc}")
      .matches("~<abc>")
      .matches("~/a\\/b/")
      .matches(code("\"\"\"", "  hello \"world\"", "  \"\"\""))
      .matches(code("~\"\"\"", "  hello", "  \"\"\""));
  }

  @Test
  public void comprehensionGenerators() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      .matches("[{X, Y} || X <- Xs && Y <- Ys]")
      .matches("[X || X <:- L]")
      .matches("[X || {ok, X} <:- L, X > 1]")
      .matches("<< <<B>> || <<B>> <:= Bin >>")
      .matches("#{K => V || K := V <:- M}")
      .matches("#{K => V || K := V <- M && _ <- L}")
      .matches("[X, X * 2 || X <- L]")
      .matches("#{K => V, V => K || K := V <- M}")
      // like erl_scan, "X<-1" is X <- 1 (generator), not X < -1
      .notMatches("X<-1")
      .matches("X < -1");
  }

  @Test
  public void nativeRecordDefinitions() {
    assertThat(g.rule(ErlangGrammarImpl.module))
      .matches("-record #point{x = 0, y = 0}.")
      .matches(code("-record #point{x = 0 :: integer(),", "  y :: integer()}."))
      .matches("-record(#point{x, y}).")
      .matches("-record(state, {a = 1, b :: atom()}).")
      .matches("-import_record(geometry, [point, line]).")
      .matches(code("-module(m).",
        "-record #point{x = 0, y = 0}.",
        "-spec norm(#geometry:point{}) -> number().",
        "norm(#geometry:point{x = X, y = Y}) -> X * X + Y * Y.",
        "get_x(P) -> P#geometry:point.x."));
  }

  @Test
  public void nativeRecordExpressions() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      .matches("#point{x = 1}")
      .matches("#geometry:point{x = 1, y = 2}")
      .matches("#?MODULE:point{x = 1}")
      .matches("#_{x = 1}")
      .matches("#if{a = 1}")
      .matches("P#geometry:point.x")
      .matches("P#_.x")
      .matches("P#geometry:point{x = 2}")
      .matches("case P of #geometry:point{x = X} -> X end")
      // classic records still work
      .matches("S#state.count")
      .matches("S#state{count = 1}")
      .matches("lists:keyfind(K, #state.count, L)");
  }

  /**
   * Expressions found in the OTP 29.2 sources that the old grammar rejected.
   */
  @Test
  public void expressionsFromRealCode() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      // named funs, also with several clauses
      .matches("fun Loop(0) -> ok; Loop(N) when N > 0 -> Loop(N - 1) end")
      .matches("F = fun Fact(N) -> N * Fact(N - 1) end")
      // unary plus
      .matches("{Min, +0.0}")
      .matches("X = +1")
      // character literals
      .matches("$\u00C0")
      .matches("$\u00F7")
      .matches("$\\x0b")
      .matches("$\\x{1F600}")
      .matches("$\\^@")
      .matches("$\\^?")
      .matches("[$\\012, $\\n, $\\\\]")
      // quoted atoms with escapes and non-ASCII names
      .matches("'\\''")
      .matches("'\\\\'")
      .matches("'\u00E4t\u00F6m'")
      .matches("\u00E5ngstr\u00F6m")
      // the function name of a remote call can come from a macro
      .matches("GenTcpMod:?FUNCTION_NAME(S, infinity)")
      .matches("Module:?WRAPPER(TestFuns)")
      // record and map operations on any expression
      .matches("#dns_rr{}#dns_rr.data")
      .matches("case X of _ -> R end#hs_data{a = 1}")
      .matches("(f())#{a => 1}")
      // record patterns in comprehension generators
      .matches("<< <<I/binary>> || #psk_identity{identity = I} <- Ids >>")
      .matches("[I || #r{id = I} <- L]")
      // nested catch
      .matches("catch catch gen_tcp:close(Port)")
      // verbatim sigils: a backslash is not an escape character
      .matches("~B\"\\\"")
      .matches("~S[a\\]");
  }

  /**
   * Expressions found in the EMQX sources that the old grammar rejected.
   */
  @Test
  public void expressionsFromEmqx() {
    assertThat(g.rule(ErlangGrammarImpl.expression))
      // field index of a record whose name comes from a macro
      .matches("[{#?CONFIG_TAB.root_key, {'$1', RootKey}}]")
      .matches("{keypos, #?TAB.state}")
      .matches("lists:keysort(#?PROGRAM_TAB.name, L)")
      // a macro that expands to map associations
      .matches("#{a => 1, ?new_pmap_collection}")
      .matches("Pmap#{Field := put(Key, Val, Pmap), ?set_dirty}")
      // catch as the right operand of an operator
      .matches("_ = is_pid(Pid) andalso catch peer:stop(Pid)")
      .matches("X = catch g()");
  }

  /**
   * Forms found in the OTP 29.2 sources that the old grammar rejected.
   */
  @Test
  public void formsFromRealCode() {
    assertThat(g.rule(ErlangGrammarImpl.module))
      // OTP 28 nominal types and ranges in types
      .matches("-nominal meters() :: number().")
      .matches("-type reg_num() :: 0 .. 1023.")
      .matches("-type letter() :: $0 .. $9 | $a .. $k.")
      // a '.' or '%' inside strings does not end the attribute
      .matches(code("-type t() :: atom(). % comment",
        "-doc \"\"\"",
        "Range `INTEGER (484..2147483647)`. Done.",
        "\"\"\".",
        "-type max() :: 484 .. 2147483647."))
      .matches("-doc \"First. Second. 100% sure\".")
      .matches(code("-define(DOC, \"\"\"",
        "  text. more }).",
        "  \"\"\").",
        "-define(C, $.).",
        "-define(S, \"\\$\")."))
      .matches(code("-ifndef(NO_DOCS).",
        "-doc \"Starts. Then stops.\" .",
        "-endif.",
        "f() -> ok."))
      // function clauses coming from macros
      .matches(code("-module(m).",
        "?FIELDS(a);",
        "?FIELDS(b).",
        "f(a) -> 1;",
        "?MORE_CLAUSES(f).",
        "?PARSE_XML_DECL(Bytes, State)."));
  }

  private static String code(String... lines) {
    return Joiner.on("\n").join(lines);
  }

}