import peewee

db = peewee.SqliteDatabase("app.db")


class Person(peewee.Model):
    full_name = peewee.CharField(max_length=100)
    email = peewee.TextField()
    aadhaar_number = peewee.CharField(max_length=12)
    pan_number = peewee.CharField(max_length=10)
    dob = peewee.DateField()

    class Meta:
        database = db
        table_name = "people"


class Helper:
    x = 1
