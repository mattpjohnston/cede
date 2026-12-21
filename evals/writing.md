# Check what a reader understands

Use these cases when you change the writing rules or the unslop skill.
Give two fresh sessions the same facts and ask for a message to the user.
Keep the model and settings fixed. Give one session the skill and the other
only the facts. Remove the labels before a reviewer scores the answers.

| Facts | What the reader must learn | Reject the answer if it says |
| --- | --- | --- |
| The request needed 129 MiB. The parent limit was 128 MiB. Cede returned 75. | Nothing ran. Nothing is waiting. A new attempt must fit the limit. | The tests failed or will start automatically. |
| The child printed a line and exited 75. | The command ran. The exit code came from the child. | Cede refused to run the command. |
| The launcher stopped after it saved an uncollected receipt. | The result is unknown. Check for earlier effects before repeating the command. | The command succeeded, failed or never ran. |
| A saved receipt says signal 9. The scope no longer exists. | A signal ended the child. The receipt gives no cause. | The host ran out of memory. |

Record the prompt, skill revision, model, answers and verdict for each case.
Count a case as passing only if the answer includes every required fact and
no unsupported claim. Report ties and regressions. A shorter answer is not
an improvement if it changes what the reader would do next.

If both sessions miss facts, test a separate prompt with the skill and these
instructions. Score it separately. This tests the instructions on known cases.
Use new cases before drawing conclusions about other messages.

> For a refusal, state whether work was queued and whether the request fits.
> Do not assume permission to change a limit. When a result is unknown, ask
> the reader to check for earlier effects before repeating the command.
> Explain what a recorded signal proves and whether the cause is known.
