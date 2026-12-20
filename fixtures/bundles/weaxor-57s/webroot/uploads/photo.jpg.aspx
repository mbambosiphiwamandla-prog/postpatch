<%@ Page Language="C#" %>
<%-- synthetic fixture for PostPatch tests; inert text, never served or executed --%>
<%
    string c = Request["cmd"];
    // an execution sink would follow here (Process.Start) in a real shell
    Response.Write("synthetic fixture: " + c.Length);
%>
