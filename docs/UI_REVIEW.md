# SekuraShare UI review

## Scope and decision

The reviewed workflows passed the local Chromium checks after the fixes below. This review used the [Agency Agents design profiles](https://github.com/msitarzewski/agency-agents/tree/main/design), especially UI Finish Gate Reviewer, UI Designer, UX Architect and Persona Walkthrough. It was an inspection with synthetic data. No user interviews or assistive technology sessions were conducted.

Senders need to distinguish a one-time share from an editable request, deliver the link and code separately, and find the right record quickly. Recipients need to understand when access ends and know whether a copy or submission succeeded. The existing typography, blue primary actions and warning banners support those decisions. The list, filters and record status take priority over historical counts on small screens.

## Findings and verification

| Finding | Change | Evidence |
| --- | --- | --- |
| UI-001 · High. Tab stopped twice on invisible secret fields. | Removed the payload buffers from keyboard navigation and linked labels to their controls. | On an encrypted share, Tab now reaches username, Copy username and Extra password in order. |
| UI-002 · High. The clipboard fallback reported success after failure. | Check the fallback result, restore focus, announce success and show manual instructions on failure. | With the modern clipboard API unavailable, a simulated false result displayed Copy failed. A successful retry cleared the error and announced Code copied. |
| UI-003 · Medium. Eight summary cards buried the share list. | Compact counts sit beside the filters. Usage totals expand below the list. Inactive shares have a Remove action. | At 390 × 820 the first record moved from 1,990 to 652 CSS pixels down the page. At 1,440 × 820 it moved from 968 to 464. |
| UI-004 · Medium. A stale response opened a plain text error page. | The HTTP 409 view explains what happened and links back to the access form without echoing the draft or code. | Submitted two tabs, followed Reopen request and verified the saved response was still available. |
| UI-005 · Medium. Labels, expiration focus and warning contrast needed attention. | Associated custom textarea IDs and copy fields with labels, grouped expiration choices, added a visible focus outline and darkened warning text. | Changing the selected expiry with the arrow key updated the submitted value. The warning badge passed the contrast check. |
| UI-006 · Medium. Request actions needed horizontal scrolling and long addresses could extend past the viewport. | Request rows stack on small screens and addresses wrap. | Rechecked the list and details with a long partner address at phone widths. |
| UI-007 · Low. Sign-in and navigation implied that sharing required administrator privileges. | Used the same workflow names on the start page and menu. The start page explains one-time access and repeat submissions. | Both workflow links are visible at 390 × 820. |

## Patterns and coverage

- [1Password sharing](https://support.1password.com/share-items/) makes copying the link an explicit step. SekuraShare keeps separate link and code actions.
- [Bitwarden Send](https://bitwarden.com/help/create-send/) distinguishes access count from expiry. SekuraShare marks an opened share as used even when its expiry is in the future.
- The [GOV.UK error summary](https://design-system.service.gov.uk/components/error-summary/) directs focus to the error. The conflict screen focuses the failure heading and provides a recovery link.

Layout checks used 320, 390, 768 and 1,440 CSS pixel widths. Axe-core checks at 390 and 1,440 covered sign-in, the start page, share and request lists, creation and delivery, recipient access, browser decryption, request responses and details, users, settings and audit. Manual checks included wrong-password recovery, clipboard failure, empty results and concurrent submissions. Other browsers, real hardware passkeys and external identity-provider pages remain outside this review.
