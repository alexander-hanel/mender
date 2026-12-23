For my vacation project, I have been digging into a sel


This might be silly but when I think of what the future of computer security, it looks like this video. 

<iframe width="560" height="315" src="https://www.youtube.com/embed/oDrYkwG6Tuo?si=1_JpMgDIMZGKTkX5" title="YouTube video player" frameborder="0" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share" referrerpolicy="strict-origin-when-cross-origin" allowfullscreen></iframe>

One agent does something bad and another agent reacts in almost real time to mitigate it. 

In the age of AI, when I think about the future of computer security, I think about this video.  We have a malicious agent perfomaing a nefarious act and another agent mitigating the act in real time. This might be idealistic or naive but it's doable. With faster and more powerful models it will be doable in production. 

 In this document I'm going to describe my vacation project which is named Mender. The concept for mender is simple: take a crash, analyze the crash and binary, propose a patch, apply the patch and then run the process again. 
 
 
 It can analze a bug crash, propose a patch, create a shim for the patch and then rerun the same process preventing the bug. 

Let's start with the standard disclaimer: Patching 

Nothing in this project is original, it consists of a crash dump analysis, a 


 My personal research project lately has consisted of finding vulnerabilies in Windows. It's not ground breaking work and I'll be working through my employer to submit them as in order not to have a conflict of interest. 