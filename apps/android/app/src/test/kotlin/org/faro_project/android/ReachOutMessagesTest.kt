package org.faro_project.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReachOutMessagesTest {
    @Test fun sentIsCountedAndOffersTheWebApp() {
        val m = ReachOutMessages.of(ReachOutAnswer.Sent(3))
        assertEquals(R.plurals.reach_out_sent, m.resId)
        assertTrue(m.quantity)
        assertEquals(3, m.count)
        assertTrue(m.offerWebApp)
        assertEquals(1, ReachOutMessages.of(ReachOutAnswer.Sent(1)).count)
    }

    @Test fun everyOtherAnswerHasItsOwnPlainText() {
        val expected = mapOf(
            ReachOutAnswer.NoAllies to R.string.reach_out_no_allies,
            ReachOutAnswer.TooMany to R.string.reach_out_too_many,
            ReachOutAnswer.NotApproved to R.string.reach_out_not_approved,
            ReachOutAnswer.NotAllowed to R.string.reach_out_not_allowed,
            ReachOutAnswer.Unreachable to R.string.reach_out_unreachable,
        )
        for ((answer, res) in expected) {
            val m = ReachOutMessages.of(answer)
            assertEquals("$answer", res, m.resId)
            assertFalse("$answer", m.quantity)
            assertFalse("$answer", m.offerWebApp)
        }
        assertEquals(expected.size, expected.values.toSet().size)
    }
}
