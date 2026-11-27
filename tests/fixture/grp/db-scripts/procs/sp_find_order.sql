CREATE PROCEDURE dbo.SP_FIND_ORDER
    @name NVARCHAR(100)
AS
BEGIN
    DECLARE @sql NVARCHAR(MAX);
    SET @sql = 'SELECT * FROM orders WHERE customer = ''' + @name + '''';
    EXEC(@sql);
END
GO
