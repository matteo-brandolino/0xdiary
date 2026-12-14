---
layout: post
title: "I passed the BSCP: the questions, the answers, no spoilers"
date: 2026-12-14
categories: [web-security, concept]
tags: [portswigger, bscp, certification, burp-suite, mystery-lab, exam-preparation, ai]
excerpt: "I passed the BSCP on my second attempt, the day after stopping at 3/6: here is how I prepared, where I got stuck, and what I can say without spoiling anything."
description: "BSCP questions and answers: preparation, difficulty compared to the labs, rabbit holes, AI and the second attempt. No exam spoilers."
lang: en
page_id: bscp-passed
permalink: /posts/bscp-passed/
---

Five out of six came quickly. Then the sixth ate most of my exam, and I finished with a quarter of an hour left. The day before I had stopped at three, inside a rabbit hole I had dug with great care.

So yes, I passed the BSCP (Burp Suite Certified Practitioner). Here are the questions worth answering, with one limit: **nothing about what was in the exam**. No topics, no payloads, no hints. PortSwigger's [terms](https://portswigger.net/web-security/certification/terms-and-conditions) forbid it, and it would ruin the exam for you too.

The public part, for orientation: four hours, two applications, three stages each, so six steps in total. When I write 3/6 or 5/6, I mean those.

## How long did you prepare?

A few months, pushing harder from September.

What helped most was [Mystery Pool]({% post_url 2026-10-04-mystery-pool %}), a small tool I built to roll a random lab only from the categories I pick. I used it to practise with the same stage division as the exam: foothold, privilege escalation, data exfiltration.

## Did taking notes help?

Definitely. Two places, both public:

- [0xdiary](https://github.com/matteo-brandolino/0xdiary), this blog: what actually happened, detours included.
- [bscp-exam-notes](https://github.com/matteo-brandolino/bscp-exam-notes): the cheat sheet, organised as signal, payload, exam stage.

The first is for understanding why. The second is for when the clock is running and "why" can wait.

## Did you pass on the first attempt?

No. The first time I stopped at 3/6, stuck in a rabbit hole.

I took the second attempt the day after. I knew I was prepared; what needed fixing was the aim, meaning not falling into the traps again. It worked, but not gracefully: 5/6 in little time, very confident, and then the last step took most of the clock.

## Is it harder than the labs?

Slightly, in my experience. Some Web Security Academy labs are hard on their own, but most sit a level below.

The difference, for me, is the traps. My impression is that the exam is deliberately built to make you fall into them, and that is why I think it is well made: it puts you in difficulty on purpose.

## What about rabbit holes?

This is the thing I would tell anyone booking it. **Don't funnel.**

The first lead that looks right is not necessarily the vulnerability. The obvious thing earns no points; the real vulnerability does. The more time you pour into one idea, the more it feels like it *must* be the one, which is a lovely way to spend an hour proving nothing.

## Can you use AI?

Yes: the [official FAQ](https://portswigger.net/web-security/certification/frequently-asked-questions) allows it, under the exam conditions. Read them before you book.

I used it mostly to build payloads, so I would not trip over a syntax error and lose time on that. With a clock running, a missing quote is an expensive hobby.

But be careful. There are rabbit holes placed on purpose, or so it felt to me, and you have to use your own head and not rely on the AI too much. If you follow a plausible suggestion without questioning it, you are still funnelling, only with company.

## What did the two attempts teach you?

Knowing the material got me to the exam. Changing direction got me through it. Between one day and the next I did not learn a new vulnerability class: I changed how long I was willing to believe my first guess.

## Takeaways

- Practise with the topic hidden and by exam stage.
- Write your own notes: one version to understand, one to look things up fast.
- Expect traps, and keep more than one hypothesis open.
- Use AI as a tool you check, not as the one doing the thinking.
- A 3/6 is information about where to aim next.

## Useful references

- [How the certification works](https://portswigger.net/web-security/certification/how-it-works)
- [Official FAQ](https://portswigger.net/web-security/certification/frequently-asked-questions)
- [botesjuan's BSCP study guide](https://github.com/botesjuan/Burp-Suite-Certified-Practitioner-Exam-Study)
- [Mystery Pool](https://matteo-brandolino.github.io/mystery-pool/)
