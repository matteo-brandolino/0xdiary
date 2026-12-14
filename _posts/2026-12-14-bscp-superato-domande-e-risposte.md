---
layout: post
title: "Ho passato il BSCP: domande, risposte, niente spoiler"
date: 2026-12-14
categories: [web-security, concept]
tags: [portswigger, bscp, certification, burp-suite, mystery-lab, exam-preparation, ai]
excerpt: "Ho passato il BSCP al secondo tentativo, il giorno dopo essermi fermato a 3/6: come mi sono preparato, dove mi sono bloccato e quello che posso raccontare senza spoiler."
description: "Domande e risposte sul BSCP: preparazione, difficoltà rispetto ai lab, rabbit hole, AI e secondo tentativo. Nessuno spoiler sull'esame."
lang: it
page_id: bscp-passed
permalink: /posts/bscp-passed/
---

Cinque su sei sono arrivati in fretta. Poi il sesto si è mangiato quasi tutto l'esame, e ho finito con un quarto d'ora di margine. Il giorno prima mi ero fermato a tre, dentro un rabbit hole che mi ero scavato con grande cura.

Quindi sì, ho passato il BSCP (Burp Suite Certified Practitioner). Qui ci sono le domande a cui vale la pena rispondere, con un limite: **niente su cosa c'era nell'esame**. Né argomenti, né payload, né indizi. I [termini](https://portswigger.net/web-security/certification/terms-and-conditions) di PortSwigger lo vietano, e ti rovinerei l'esame.

La parte pubblica, per orientarsi: quattro ore, due applicazioni, tre stage ciascuna, quindi sei passaggi in tutto. Quando scrivo 3/6 o 5/6 intendo quelli.

## Quanto è durata la preparazione?

Alcuni mesi, spingendo di più da settembre.

La cosa che mi è servita di più è [Mystery Pool]({% post_url 2026-10-04-mystery-pool-strumento %}), un piccolo strumento che ho sviluppato per tirare un lab a caso solo tra le categorie che scelgo. L'ho usato per allenarmi con la stessa divisione in stage dell'esame: foothold, privilege escalation, data exfiltration.

## Prendere appunti è servito?

Sicuramente. In due posti, entrambi pubblici:

- [0xdiary](https://github.com/matteo-brandolino/0xdiary), questo blog: cosa è successo davvero, deviazioni comprese.
- [bscp-exam-notes](https://github.com/matteo-brandolino/bscp-exam-notes): il cheat sheet, organizzato per segnale, payload e stage d'esame.

Il primo serve a capire il perché. Il secondo serve quando il timer corre e il perché può aspettare.

## L'hai passato al primo tentativo?

No. La prima volta mi sono fermato a 3/6, finito in un rabbit hole.

Il secondo tentativo l'ho fatto il giorno dopo. Sapevo di essere preparato, c'era da aggiustare il tiro, cioè non ricadere nelle trappole. Ha funzionato, ma non con eleganza: 5/6 in poco tempo, molto fiducioso, e poi l'ultimo passaggio si è preso la maggior parte del cronometro.

## È più difficile dei lab?

Leggermente, per come l'ho vissuto. Alcuni lab della Web Security Academy sono difficili di loro, ma per lo più stanno un livello sotto.

La differenza, per me, sono le trappole. La mia impressione è che l'esame sia costruito apposta per farti cadere, e proprio per questo lo trovo fatto bene: ti mette in difficoltà di proposito.

## E i rabbit hole?

È la cosa che direi a chiunque lo stia per prenotare. **Non andare a imbuto.**

La prima pista che sembra giusta non è per forza la vulnerabilità. Quello che è ovvio non dà punti, la vulnerabilità vera sì. Più tempo versi in un'idea, più ti sembra che *debba* essere quella: un ottimo modo per passare un'ora a non dimostrare niente.

## Si può usare l'AI?

Sì: la [FAQ ufficiale](https://portswigger.net/web-security/certification/frequently-asked-questions) la permette, nel rispetto delle condizioni d'esame. Leggile prima di prenotare.

Io l'ho usata soprattutto per costruire i payload, così da non inciampare in qualche errore di sintassi e perdere tempo per quello. Con il timer che corre, una virgoletta mancante è un hobby costoso.

Ma attenzione. Ci sono rabbit hole messi apposta, o almeno così mi è sembrato, e bisogna metterci la testa senza affidarsi troppo all'AI. Se segui un suggerimento plausibile senza metterlo in discussione stai sempre andando a imbuto, solo in compagnia.

## Cosa ti hanno insegnato i due tentativi?

Conoscere la materia mi ha portato all'esame. Saper cambiare strada me l'ha fatto passare. Tra un giorno e l'altro non ho imparato una nuova classe di vulnerabilità: ho cambiato quanto tempo ero disposto a credere alla mia prima ipotesi.

## Takeaways

- Allenati con l'argomento nascosto e per stage d'esame.
- Scrivi i tuoi appunti: una versione per capire, una per ritrovare le cose in fretta.
- Aspettati le trappole e tieni aperta più di un'ipotesi.
- Usa l'AI come uno strumento da controllare, non come chi ragiona al posto tuo.
- Un 3/6 è un'informazione su dove mirare dopo.

## Riferimenti utili

- [Come funziona la certificazione](https://portswigger.net/web-security/certification/how-it-works)
- [FAQ ufficiale](https://portswigger.net/web-security/certification/frequently-asked-questions)
- [La guida BSCP di botesjuan](https://github.com/botesjuan/Burp-Suite-Certified-Practitioner-Exam-Study)
- [Mystery Pool](https://matteo-brandolino.github.io/mystery-pool/)
