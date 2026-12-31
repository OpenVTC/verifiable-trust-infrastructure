//! The descriptions of administrator actions that this client knows, each by its digest.
//!
//! A community describes an action with a title, an effect and named pointers into the payload
//! (`docs/05-design-notes/vtc-action-list.md` §7a.2). Those words are the community's own, and
//! no decision signs them, so an approver is shown them only when they are the ones released
//! with this client. A digest covers the action's kind and task type as well, so a description
//! cannot stand in for another kind of action.
//!
//! `vtc-service` tests that every template it renders is listed. When a template changes, add
//! its new digest and keep the old one for as long as a supported release sends it: a client is
//! often newer than the community it talks to.

/// SHA-256 over each template's RFC 8785 form, as a base58btc multihash.
const KNOWN: &[&str] = &[
    // acl.grant.authority
    "zQmZr8mXvAph3Sxdxbv9ge82svqswrBn9xunstWKDsSD1tG",
    "zQmXa9sTSnLan8LEf7QyEzavkt5doEHVz6jZ9c34Yg8bKi9",
    "zQmNiciJtH7xnKdQUxEwp44mpbCrVt8tfBrt1XKg7VfAc71",
    "zQmQBA6WoTVVo2wBJrmkJwTnefj6q1Hgwc2BWFTCCPpWnQT",
    "zQmVAPMeYXgX9bUi5HruaPFxBLsW1ZJNkbRss6VixMz48vt",
    "zQmQX9Dx7cDqLtcoTNuDSWWo5nJTGecB9CqRLKgpd4es1c9",
    "zQmeeEJA8obiMqBSq33xo2prbmZcPzPd3SfenmT58Km7LRZ",
    // acl.reduce.authority
    "zQmQVW9TAVk3kGCAiCwc7vvyhKCXYJobPYRxxfD9nphPMfi",
    "zQmPdSegnSr9GKnqAyFoiBrBQV4pHHHea4sQ9oKeyu1FsSq",
    "zQmemh2M3haEy21mKWDKRoaswuSUeD6oSRyjUKGwUSENWZz",
    "zQmfJss7J6uNUdyZPUC64BoJ971CdnTfgd6BVEQd7aFjYwD",
    "zQmVaCUmy3N7wVQzue2V83SUe7tGyfdEzN1Hf2JtZNQN48D",
    "zQmeCY9qpg9hodHh6SWPsDdDsbfR3GKxnP8nXZm8VqVv7L3",
    "zQmNWjHGRwDCfUsvVFxx6o6eXczqjQTepMEKwkS3qqNo1N6",
    "zQmaAjJC1L9w3pbUTEbWfhzfBdUpv8pofDZvL6mWSpU2eWk",
    "zQmPDwBktx52yrW3HneQuL8AbdZ44d6bq5K5WkU51jN38jD",
    "zQmfHspRZaXfEPkeAyqcFkpgqYT2RCqXjjnXVZmFhsaJQcu",
    "zQmc2FGMz27Bqiu3CPpy5BrVBWyst3RkfWhfk322QWzu6mR",
    // admin.invite.create
    "zQmXg9RsQh74pTGLccB8ENC4trXmhB5MfYzN8VG7Mzb6Zuw",
    "zQmSXC2GaMpizs4kKRhz4nBchZikWjqHAoeDfA5D7fVizgp",
    // config.threshold.lower
    "zQmeGT7ztnicC5RScp86U5Yjq1s3vhtzZof8yYy6sWi9cYP",
    "zQmQ6yxgM1HYuJkY4RvQDYiB7NyfsFeAeYzcPnh6d5rrrPc",
    // config.witnesses.change
    "zQmYGMiMk9SpEJwJ7g4EpxKCourBJVRP6PnmHMzYccbQugH",
    "zQmathdofD8yrXDQ2AuSfsWwjjKdx9RdPkAnC2r7qdU79hc",
    // election.binding.create
    "zQmRruPSiJx9JHEBJCdQiH1qXMTdqf2Dy6yL1WmUJqTU8mX",
    "zQmSCbudt2Arz4PCwpWmzhMhA4gLfVjxmAd5UMZi8bef7hq",
    "zQmR79wDEhh2mEJLRAbTgWiYWgtEby8xcwzEQFQQJ63mqZs",
    "zQmVDaP58EusQDuDEKJ9TU289EvDHpbQwdYbzZhZoF5BSEE",
    "zQmPhCB9cFvVwaEUCotnGDyxyAPZTQhwabsrYi7CGwWYqvk",
    // directory.field.widen
    "zQmafxMMkTfH4kb9QgoUQEJtUs4tuZFvqM8nxhjEawj6vYZ",
    // policy.recognition.change
    "zQmbvZxPwfxKg7j3MNguVQNJXVwVcfrRbBQZiWrWyfszTm3",
    "zQmSdYoQSJ79w1Di8LMr3QJKcjLt47c2DdH2F9gbfoLF6hv",
    // join.criteria.hiddenVetting
    "zQmfB8sMNE5otp8D7uYDLeBuWhHfLHQUe3BPCVrwqNWyRDi",
    "zQmcN7gkKudstTLhhf5kKTrS6eoxNyS5hBkjSGzoK8nYcKL",
    // join.criteria.change
    "zQmbgGnKd4rpcj5dPZsKGTrL48wFiL5jGnyyUe9o3JcP5mr",
    "zQmaKTFtV3fF3hBkeWwduWohd35nePzqcEvBP95HLa3e7Pu",
    // policy.authority.change
    "zQmTE3m6nY2PUjccPc1kXE8E3qUg1B44XhN2Tvgy5JHNPLv",
    "zQmTqKd5UoQZfTy7giJU9KFWFyhUbqxAtr5XWoUB9BLncBL",
    // operator.offlineWrite
    "zQmaFWSdUF1Ais5qw1yGuSM6oxkarq9VQ4ZKd52ikKXiRcR",
    "zQmcx336K693LHuAKosCP9avuLZWauw1vome6VBxWBFDiqK",
    "zQmW1XdJcCdwM5caRgmG8ACMPNRREm8XF3krrheoCRYAnmD",
    // acl.role.define
    "zQmf6erEaANYgarV9c8frmZSZ8R5XuomNdXxGNQ8FAZ2QUh",
    // acl.role.delete
    "zQmNmqjjmZmPfvapiR91YcFDgXtg1xdAw3QNwaQemrEHL8U",
    // backup.restore
    "zQmY89pWbScF2Mj1B1tWXJrtKPyhqcWDJDiV8eKCTchKscE",
    // acl.grants.review
    "zQmes3QBrvXfxcwu7tyU7gk58b8RrLfrQiteFRJGCwDYS4S",
    // gitNs.breakGlass.review
    "zQmc83acTt15e5rhcZi7TKnXt2NNBPB3zZ7cShQhbjvCkcP",
    // member.join.review
    "zQmaxhUVhRYpEsMxfAzJWuoHvzVKmcbKSmZ2JjG8kQaHzW1",
    // vetting.vetter.review
    "zQmUkpqTHxwn2uZT9kkTSeBKfqt3z1JmGzCs8dornfjabMw",
    // vetting.withdrawal.review
    "zQmcUNShH782uKh8YFnXsQ322vCS2Hs6U9tJv8SLABeKmBV",
    // events.report.review
    "zQmVyH2yStmxBktDuF8xcNy6hLhZXBuHAYF39fivkCqryRh",
    // rooms.community.removal.expedite
    "zQmcVndL8yfwgiJNRkAsnXzY1ZEzb4H8MLHPdmWBZDKGztA",
    // rooms.community.removal
    "zQmSgMguyVnKnTs8aGA4r2yjmNVRQfh1qVkkdQjCvjnqAWb",
    "zQmYG9Vx7rRLUcb3wvBMXR8BnNaWBfoj6TtvkjJjncRv4Vr",
    "zQmZcC6xYqjDqhgm3iS7aHV4z9u89UAPZ9u4BZYynDrZ7jf",
    "zQmXLHtNTSm3KMuZMdKQLPpBXr7MG1pKrVyumFz3LQSSFug",
    // rooms.community.removal.settings
    "zQmVVMotzniykuxjJ1stSpzxrSk8kvMDK3egeHtu9JprGoX",
    // rooms.didRetirement.review
    "zQmaKFiQhCTp8yvGqWQgkMSL22LsA28Ra1mXWA5Z1x6xSvH",
    // elections.ballotBox.review
    "zQmdTWjp5zvf6hvsfLfM8TmPag1Wdxjao3c3v2zcy8K6L59",
    // member.admit
    "zQmbYVQV8iyGc9pCgXB3mD1s7dYXRYEBmHNyHcQnEkeaH6C",
    // member.makeMembership
    "zQmYUPeQMYvpEnuBu9RCX4BSvQ5Nmpz4t2sRxKpyQpg6FVB",
    // storage.config.create
    "zQmbKUbMCxeKhULY9Ea5CL5SYQozDAE4ithNpnKx7jCQZAJ",
    "zQmSJcki3MwXF8HBUbPpwZScUm4HuzqomYhA825hYGLbmyN",
    "zQmPUm3o1m98v5TKrsQ6RsAXMRWw1fqSDnwN3iFrJK5Awrx",
    // storage.config.update
    "zQmUr4boR7Uk2yrYFGFggoTMbcK33AVKA8DbZUKct3bbGqN",
    "zQmbqMzuGGxuGv2dmp6qVDQnZTeGvJSYU93eg8JiaxdirAi",
    "zQmc2DLfT3ZNgo31ctpTvACDFoy1yiWAbdEBmtAbswkFfKT",
    // storage.config.retire
    "zQmW4jo3NSHqJGAeDeEPzJt1fUgdDAeAsur9ehhSCyA4bEh",
    "zQmdCZnjZerPoDQQaiDinpjZbxKPkB1d5MLLwV1iYDbt75M",
    // rooms.storage.assign
    "zQmZWR9odGdRi5noLhZxgzSrNk3YRF5ZWH4JaNVBYMqMKja",
    "zQmer3KKgKaxJV2UUTH3jyEVyQeaQ2MuBHZvfYxAerEka2L",
    // rooms.storage.migrate
    "zQmZamMHumTwGimMGYsuEGBoxvuYmEozzpkSStPjrZHrShX",
    "zQmR7m9q28aLudzaema3wPTgyt9VJnPAVoSykoCL14YiVAN",
    "zQmdLkFUd8giwGZH79H1htDfCrSxJWE9mKwpSSkbhhQRjGy",
    // storage.credential.set
    "zQmTzhrbBfZEaijm2CMzMvNzeYzPBA4RW1DBJRWPTwJc3XL",
    "zQmf4q7oZzgLTPjF4bavNePfvEhwPdG53CG2XVMgYfKHYex",
];

/// Whether `digest` is that of a template this client was released with.
#[must_use]
pub fn is_known(digest: &str) -> bool {
    KNOWN.contains(&digest)
}
