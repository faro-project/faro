package org.faro_project.ally.push

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PushOptionsTest {
  @Test
  fun allFourMakeOptions() {
    val o = PushOptions.from(" faro-test ", "1:123:android:abc", "AIzaTest", "123")
    assertEquals(PushOptions("faro-test", "1:123:android:abc", "AIzaTest", "123"), o)
  }

  @Test
  fun aBuildWithoutThemHasNoPush() {
    assertNull(PushOptions.from("", "", "", ""))
    assertNull(PushOptions.from(null, null, null, null))
  }

  @Test
  fun oneMissingIsNone() {
    assertNull(PushOptions.from("faro-test", "1:123:android:abc", "AIzaTest", ""))
    assertNull(PushOptions.from("faro-test", "   ", "AIzaTest", "123"))
    assertNull(PushOptions.from(null, "1:123:android:abc", "AIzaTest", "123"))
  }

  @Test
  fun aPhoneWithoutPlayServicesIsNamed() {
    assertEquals(
      Refusal.NO_PLAY_SERVICES,
      Refusal.ofFailure("java.io.IOException: MISSING_INSTANCEID_SERVICE")
    )
  }

  @Test
  fun aFailureCarriesFirebasesWord() {
    assertEquals("no_push_address: SERVICE_NOT_AVAILABLE", Refusal.ofFailure("SERVICE_NOT_AVAILABLE"))
    assertEquals("no_push_address", Refusal.ofFailure(null))
    assertEquals("no_push_address", Refusal.ofFailure("  "))
  }

  @Test
  fun aReasonIsShortAndPrintable() {
    val reason = Refusal.ofFailure("é\n" + "x".repeat(500))
    assertTrue(reason, reason.startsWith("no_push_address: x"))
    assertTrue(reason, reason.length <= "no_push_address: ".length + 120)
    assertTrue(reason, reason.all { it in ' '..'~' })
  }

  @Test
  fun theRustHalfCanTellTheRefusalsApart() {
    // src/lib.rs looks for these words, in this order.
    val words = listOf("no_push_address", "permission_denied", "no_play_services", "push_unavailable")
    val refusals = listOf(
      Refusal.ofFailure("TOO_MANY_REGISTRATIONS"),
      Refusal.PERMISSION,
      Refusal.NO_PLAY_SERVICES,
      Refusal.NOT_BUILT
    )
    for ((i, refusal) in refusals.withIndex()) {
      assertEquals(refusal, i, words.indexOfFirst { refusal.contains(it) })
    }
  }
}
