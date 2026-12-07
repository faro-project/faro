package org.faro_project.android

/** What happened when the member tapped Reach out; the core's `ReachOutResult` as plain Kotlin. */
sealed interface ReachOutAnswer {
    data class Sent(val recipients: Int) : ReachOutAnswer
    data object NoAllies : ReachOutAnswer
    data object TooMany : ReachOutAnswer
    data object NotApproved : ReachOutAnswer
    data object NotAllowed : ReachOutAnswer
    data object Unreachable : ReachOutAnswer
}

/**
 * The words shown for one answer: a string resource, or (when [quantity] is set) a plurals resource
 * counted by [count]. [offerWebApp] adds the "You'll see who answers" line and the Open the web app
 * button.
 */
data class ReachOutMessage(
    val resId: Int,
    val quantity: Boolean,
    val count: Int,
    val offerWebApp: Boolean,
)

object ReachOutMessages {
    /** Pure: the mapping from an answer to its string resource, tested on the JVM. */
    fun of(answer: ReachOutAnswer): ReachOutMessage = when (answer) {
        is ReachOutAnswer.Sent ->
            ReachOutMessage(R.plurals.reach_out_sent, quantity = true, count = answer.recipients, offerWebApp = true)
        ReachOutAnswer.NoAllies -> text(R.string.reach_out_no_allies)
        ReachOutAnswer.TooMany -> text(R.string.reach_out_too_many)
        ReachOutAnswer.NotApproved -> text(R.string.reach_out_not_approved)
        ReachOutAnswer.NotAllowed -> text(R.string.reach_out_not_allowed)
        ReachOutAnswer.Unreachable -> text(R.string.reach_out_unreachable)
    }

    private fun text(id: Int) = ReachOutMessage(id, quantity = false, count = 0, offerWebApp = false)
}
