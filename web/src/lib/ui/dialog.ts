// Helpers for the `<dialog>`s that pages keep and open with `showModal()`.
// (A dialog that exists only while it shows is `Modal.svelte`.)

/**
 * A `close` handler that runs `done` once the closed dialog has finished
 * fading away (app.css, "Dialogs"). For a dialog whose contents depend on
 * what `done` clears: cleared at once, the dialog would empty and collapse
 * while it is still on its way out.
 *
 * `done` isn't run if the dialog was opened again in the meantime: whoever
 * opened it has set its state anew.
 */
export function afterClose(done: () => void): (e: Event) => void {
	return (e) => {
		const dialog = e.currentTarget as HTMLDialogElement;
		void Promise.allSettled(dialog.getAnimations().map((a) => a.finished)).then(() => {
			if (!dialog.open) done();
		});
	};
}
