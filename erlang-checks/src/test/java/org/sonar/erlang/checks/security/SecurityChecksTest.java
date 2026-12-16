/*
 * SonarQube Erlang Plugin
 * Copyright © 2012-2018 Tamas Kende <kende.tamas@gmail.com>
 * Copyright © 2018 Denes Hegedus (Cursor Insight Ltd.) <hegedenes@cursorinsight.com>
 * Copyright © 2020 Andris Raugulis <moo@arthepsy.eu>
 * Copyright © 2021 Daniils Petrovs <dpetrovs@evolution.com>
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
package org.sonar.erlang.checks.security;

import org.junit.Test;
import org.sonar.erlang.checks.TestHelper;
import org.sonar.squidbridge.api.SourceFile;
import org.sonar.squidbridge.checks.CheckMessagesVerifier;
import org.sonar.squidbridge.checks.SquidCheck;
import org.sonar.sslr.parser.LexerlessGrammar;

import java.io.File;

public class SecurityChecksTest {

  private static CheckMessagesVerifier verify(String fixture, SquidCheck<LexerlessGrammar> check) {
    SourceFile file = TestHelper.scanSingleFile(new File("src/test/resources/checks/security/" + fixture), check);
    return CheckMessagesVerifier.verify(file.getCheckMessages());
  }

  /** Asserts issues on exactly the given lines; checks the message too when it is not null. */
  private static void assertIssues(String fixture, SquidCheck<LexerlessGrammar> check, String message, int... lines) {
    CheckMessagesVerifier verifier = verify(fixture, check);
    for (int line : lines) {
      verifier.next().atLine(line);
      if (message != null) {
        verifier.withMessage(message);
      }
    }
    verifier.noMore();
  }

  @Test
  public void atom_exhaustion() {
    assertIssues("atom_exhaustion.erl", new AtomExhaustionCheck(), null, 5, 6, 7);
  }

  @Test
  public void unsafe_binary_to_term() {
    assertIssues("unsafe_binary_to_term.erl", new UnsafeBinaryToTermCheck(),
      "Make sure this binary cannot come from an untrusted source, or decode it with binary_to_term(Bin, [safe]).", 5, 6);
  }

  @Test
  public void os_command_execution() {
    assertIssues("os_command.erl", new OsCommandExecutionCheck(), null, 5, 7);
  }

  @Test
  public void dynamic_code_execution() {
    assertIssues("dynamic_code.erl", new DynamicCodeExecutionCheck(), null, 5, 6, 7, 8, 9);
  }

  @Test
  public void weak_hash_algorithm() {
    verify("weak_hash.erl", new WeakHashAlgorithmCheck())
      .next().atLine(5)
      .next().atLine(6).withMessage("Make sure that hashing with md5 is safe here; use sha256 or stronger for security purposes.")
      .next().atLine(7)
      .next().atLine(8)
      .noMore();
  }

  @Test
  public void weak_cipher_algorithm() {
    verify("weak_cipher.erl", new WeakCipherAlgorithmCheck())
      .next().atLine(5).withMessage("Use a strong cipher such as aes_256_gcm or chacha20_poly1305 instead of des_ede3_cbc.")
      .next().atLine(6).withMessage("Use a strong cipher such as aes_256_gcm or chacha20_poly1305 instead of rc4.")
      .next().atLine(7).withMessage("Use a strong cipher such as aes_256_gcm or chacha20_poly1305 instead of aes_128_ecb.")
      .noMore();
  }

  @Test
  public void insecure_random() {
    assertIssues("insecure_random.erl", new InsecureRandomCheck(),
      "Make sure that using this pseudorandom number generator is safe here;"
        + " use crypto:strong_rand_bytes/1 for tokens, keys and nonces.", 5, 6, 7, 8);
  }

  @Test
  public void hardcoded_cookie() {
    assertIssues("hardcoded_cookie.erl", new HardcodedCookieCheck(),
      "Do not hard-code the distribution cookie; read it from a protected file or the environment.", 5, 6, 7, 9, 10);
  }

  @Test
  public void ssh_daemon() {
    assertIssues("ssh_daemon.erl", new SshDaemonCheck(),
      "Make sure this SSH daemon is hardened: bind it to a trusted interface, restrict auth_methods and users,"
        + " replace or disable the Erlang shell, and keep OTP patched.", 5, 6, 7);
  }

  @Test
  public void infinite_timeout_call() {
    assertIssues("infinite_timeout.erl", new InfiniteTimeoutCallCheck(),
      "Make sure an infinite timeout is intended here; a stuck callee blocks this process forever.", 5, 6, 7, 8);
  }

  @Test
  public void tls_verify_none() {
    assertIssues("tls_verify_none.erl", new TlsVerifyNoneCheck(),
      "Enable certificate validation: use {verify, verify_peer} with {cacerts, public_key:cacerts_get()}"
        + " or {cacertfile, File}.", 5, 7, 12, 15);
  }

  @Test
  public void weak_tls_version() {
    assertIssues("weak_tls_version.erl", new WeakTlsVersionCheck(),
      "Only allow 'tlsv1.2' and 'tlsv1.3' (and 'dtlsv1.2'): older protocol versions are deprecated.", 5, 7, 11);
  }

  @Test
  public void hardcoded_password() {
    verify("hardcoded_password.erl", new HardcodedPasswordCheck())
      .next().atLine(5).withMessage("Make sure this credential (password) is not a real secret;"
        + " load it from configuration or a secret store instead.")
      .next().atLine(6)
      .next().atLine(7).withMessage("Make sure this credential (client_secret) is not a real secret;"
        + " load it from configuration or a secret store instead.")
      .next().atLine(21).withMessage("Make sure this credential (pwd) is not a real secret;"
        + " load it from configuration or a secret store instead.")
      .next().atLine(22)
      .next().atLine(25).withMessage("Make sure this credential (db_password) is not a real secret;"
        + " load it from configuration or a secret store instead.")
      .next().atLine(26)
      .next().atLine(27)
      .next().atLine(28).withMessage("Make sure this credential (Password) is not a real secret;"
        + " load it from configuration or a secret store instead.")
      .next().atLine(32).withMessage("Make sure this credential (password) is not a real secret;"
        + " load it from configuration or a secret store instead.")
      .next().atLine(33).withMessage("Make sure this credential (api_key) is not a real secret;"
        + " load it from configuration or a secret store instead.")
      .noMore();
  }

  @Test
  public void credential_keys_and_test_files() {
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isCredentialKey("password"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isCredentialKey("Password"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isCredentialKey("DB_PASSWORD"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isCredentialKey("root_pwd"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isCredentialKey("aws_secret_access_key"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isCredentialKey("password_hash"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isCredentialKey("pwd_policy"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isCredentialKey("username"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isTestFileName("emqx_authn_SUITE.erl"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isTestFileName("emqx_authn_tests.erl"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isTestFileName("emqx_authn.erl"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isTestFileName("suite.erl"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isInTestDirectory("apps/emqx_bridge/test/emqx_bridge_v2_testlib.erl"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isInTestDirectory("C:\\src\\app\\test\\helpers.erl"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isInTestDirectory("apps/emqx_auth/src/emqx_authn.erl"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isInTestDirectory("apps/latest/src/a.erl"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isInTestDirectory("apps/emqx/test/props/prop_emqx_base62.erl"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isInTestDirectory("/home/ci/test/ws/apps/emqx/src/emqx.erl"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isInTestDirectory(
      "erlang-checks/src/test/resources/checks/security/hardcoded_password.erl"));
  }

  @Test
  public void test_or_example_function_names() {
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isTestOrExampleFunction("login_test"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isTestOrExampleFunction("login_test_"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isTestOrExampleFunction("connector_example"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isTestOrExampleFunction("sample_response"));
    org.junit.Assert.assertTrue(HardcodedPasswordCheck.isTestOrExampleFunction("api_examples"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isTestOrExampleFunction("connect"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isTestOrExampleFunction("resample_config"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isTestOrExampleFunction("counterexample_db"));
    org.junit.Assert.assertFalse(HardcodedPasswordCheck.isTestOrExampleFunction(null));
  }

}