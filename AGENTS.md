# Amazon SES: notes

OxidStore plugin of type `email`. It sends the store's transactional e-mail (orders, account,
password recovery) through Amazon SES (API v2). It replaces SMTP while it is active.

- Settings: `region`, `access_key_id` and `secret_access_key` (secret, stored encrypted). Use an IAM
  user that may only send e-mail.
- The sender address and name are settings of this plugin (`from_email`, `from_name`). When they are
  empty, the store's e-mail settings are used. The address or its domain must be verified in SES, in
  the same region.
- Requests are signed with AWS Signature Version 4. The plugin has no clock, so the core passes
  `amz_date` and `date_stamp` in the input.
- Only `email.*.amazonaws.com` is allowed, and the region is checked so it cannot change the host.
  Messages are never logged, because they can hold sign-in codes and reset links.
- A failed send reaches the Admin with a reason: refused keys, rejected message (for example an
  unverified address in the SES sandbox), limit reached or outage.
- The Test tab of the plugin in the Admin sends a test message with the saved settings, even before
  the plugin is active, so a wrong key or an unverified sender shows up before it matters.
- The message goes as text and as HTML (`html`, with the store's logo and color). A core that does not send `html` gets a text-only message.
