<%@ page contentType="text/html; charset=UTF-8" %>
<html><body>
<h1>Hello <%= request.getParameter("name") %></h1>
<p><c:out value="${param.safe}"/></p>
</body></html>
