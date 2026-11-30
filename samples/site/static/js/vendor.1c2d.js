/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */
!function(e,t){"use strict";}(window);
(function(){function r(e,t){return fetch("/api/v3"+e,{method:"POST",body:JSON.stringify(t)})}
var q={kind:"Document",definitions:[{kind:"OperationDefinition",operation:"mutation",name:{kind:"Name",value:"UpdateEmail"},variableDefinitions:[{kind:"VariableDefinition",variable:{kind:"Variable",name:{kind:"Name",value:"email"}}}],selectionSet:{}}]};
r("/profile/email",{email:n.email,otp:n.otp});
window.addEventListener("message",function(e){document.getElementById("toast").innerHTML=e.data.msg});
})();
