# Independent text review of the exact authentication pair

Reviewer: /root/linux_userspace.

Scope: the author supplied the exact source delta and original instruction sequence in a collaboration message. The reviewer did not read candidate files, invoke an environment/device tool, run tests, or validate actual receipts.

Finding: no additional semantic blocker relative to the existing process-wide plain-pointer ABI was identified in the supplied delta. AuthIA2/AuthIB2 write X17 and consume X16/X15. The proposed NOP adds no memory operation, SVC or direct exclusive-monitor operation. Exact-word partitioning in one held decoder session does not add support for other PAuth-LR/GCS instructions, and keeping word_writes=None is conservative.

Required limitation: authentication failure can produce a failed pointer or an exception in the original architecture. The same_no_memory_or_monitor_operation label must not be presented as preservation of source authentication or authentication-failure exception behavior. It applies only under the existing explicit plain-pointer compatibility contract, with authentication_preserved=false. It must not authorize original PAC-bearing pointer representations or bypass the process-domain requirement. The existing 19 live escapes plus 728 newly introduced SVC operations remain rejected as a mixed domain.

The author accepted this limitation. This document is a faithful record of text review, not a claim of independent file or runtime verification.
